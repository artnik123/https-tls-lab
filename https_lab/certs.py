import argparse
from pathlib import Path
import subprocess


def openssl(directory, *arguments):
    subprocess.run(
        ("openssl", *arguments), cwd=directory, capture_output=True, text=True,
        check=True, timeout=20,
    )


def generate(directory):
    directory = Path(directory).resolve()
    directory.mkdir(parents=True, exist_ok=True)
    root = (
        "-subj", "/CN=Portfolio QA Root",
        "-addext", "basicConstraints=critical,CA:TRUE,pathlen:1",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
    )
    openssl(
        directory, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-days", "30", "-sha256", "-keyout", "root.key", "-out", "root.pem", *root,
    )
    extensions = {
        "intermediate": (
            "basicConstraints=critical,CA:TRUE,pathlen:0\n"
            "keyUsage=critical,keyCertSign,cRLSign\n"
            "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n"
        ),
        "server": (
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n"
            "subjectAltName=DNS:localhost,IP:127.0.0.1\n"
            "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n"
        ),
    }
    for name, authority, serial, cn in (
        ("intermediate", "root", "2", "Portfolio QA Intermediate"),
        ("server", "intermediate", "3", "localhost"),
    ):
        (directory / f"{name}.ext").write_text(extensions[name], encoding="ascii")
        openssl(
            directory, "req", "-new", "-newkey", "rsa:2048", "-nodes",
            "-subj", f"/CN={cn}", "-keyout", f"{name}.key", "-out", f"{name}.csr",
        )
        openssl(
            directory, "x509", "-req", "-in", f"{name}.csr", "-CA",
            f"{authority}.pem", "-CAkey", f"{authority}.key", "-set_serial", serial,
            "-days", "30", "-sha256", "-extfile", f"{name}.ext", "-out", f"{name}.pem",
        )
        (directory / f"{name}.csr").unlink()
        (directory / f"{name}.ext").unlink()
    (directory / "fullchain.pem").write_bytes(
        (directory / "server.pem").read_bytes() + (directory / "intermediate.pem").read_bytes()
    )
    for name in ("root", "intermediate"):
        (directory / f"{name}.key").unlink()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory")
    args = parser.parse_args()
    try:
        generate(args.directory)
    except subprocess.CalledProcessError as error:
        parser.exit(1, error.stderr)


if __name__ == "__main__":
    main()
