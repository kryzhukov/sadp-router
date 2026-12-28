#!/usr/bin/env python3
"""Build a small Entware .ipk (gzip-compressed outer tar) for one architecture."""
import argparse
import gzip
import hashlib
import io
import os
import tarfile

VERSION = "0.5.7"


def tar_gz(entries):
    """Return a deterministic gzip-compressed tar archive (mtime 0)."""
    raw = io.BytesIO()
    with gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.GNU_FORMAT) as tf:
            for name, data, mode in entries:
                ti = tarfile.TarInfo(name)
                ti.mode = mode
                ti.mtime = 0
                ti.uid = ti.gid = 0
                ti.uname = ti.gname = "root"
                if name.endswith("/"):
                    ti.type = tarfile.DIRTYPE
                    ti.size = 0
                    tf.addfile(ti)
                else:
                    ti.size = len(data)
                    tf.addfile(ti, io.BytesIO(data))
    return raw.getvalue()

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", required=True)
    ap.add_argument("--arch", required=True, help="e.g. aarch64-3.10")
    ap.add_argument("--outdir", required=True)
    ap.add_argument("--version", default=VERSION)
    args = ap.parse_args()

    os.makedirs(args.outdir, exist_ok=True)
    pkgdir = os.path.dirname(os.path.abspath(__file__)) + "/../packaging/entware"
    binary = open(args.binary, "rb").read()
    init = open(pkgdir + "/S99sadp-web", "rb").read()
    conf = open(pkgdir + "/sadp-web.conf", "rb").read()

    control = (
        "Package: sadp-web\n"
        f"Version: {args.version}-1\n"
        "Section: net\n"
        "Priority: optional\n"
        f"Architecture: {args.arch}\n"
        "Conffiles:\n"
        f" /opt/etc/sadp-web.conf {hashlib.md5(conf).hexdigest()}\n"
        f"Installed-Size: {max(1, (len(binary) + 1023) // 1024)}\n"
        "Maintainer: sadp-router\n"
        "Description: Hikvision SADP discovery and device setup Web UI\n"
        " Discovers Hikvision/HiLook DVRs, NVRs, cameras and intercoms on the\n"
        " LAN using SADP multicast/broadcast. Includes network setup, password\n"
        " change/reset, activation, lamp and firmware upload behind confirmation.\n"
    ).encode("utf-8")
    postinst = b"#!/bin/sh\n[ -n \"$IPKG_INSTROOT\" ] || /opt/etc/init.d/S99sadp-web start >/dev/null 2>&1 || true\nexit 0\n"
    prerm = b"#!/bin/sh\n[ -n \"$IPKG_INSTROOT\" ] || /opt/etc/init.d/S99sadp-web stop >/dev/null 2>&1 || true\nexit 0\n"

    control_tar = tar_gz([
        ("./", b"", 0o755),
        ("./control", control, 0o644),
        ("./postinst", postinst, 0o755),
        ("./prerm", prerm, 0o755),
    ])
    data_tar = tar_gz([
        ("./", b"", 0o755),
        ("./opt/", b"", 0o755),
        ("./opt/bin/", b"", 0o755),
        ("./opt/bin/sadp-web", binary, 0o755),
        ("./opt/etc/", b"", 0o755),
        ("./opt/etc/init.d/", b"", 0o755),
        ("./opt/etc/init.d/S99sadp-web", init, 0o755),
        ("./opt/etc/sadp-web.conf", conf, 0o600),
    ])
    # Entware's opkg uses a gzip-compressed tar as the outer .ipk container.
    outer_tar = tar_gz([
        ("./debian-binary", b"2.0\n", 0o644),
        ("./data.tar.gz", data_tar, 0o644),
        ("./control.tar.gz", control_tar, 0o644),
    ])
    out = os.path.join(args.outdir, f"sadp-web_{args.version}_{args.arch}.ipk")
    with open(out, "wb") as f:
        f.write(outer_tar)
    print(out, os.path.getsize(out))


if __name__ == "__main__":
    main()
