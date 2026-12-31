#!/usr/bin/env python3
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
################################################################################
"""Generate rich X.509 certificate, CSR, and CLI seed corpora."""

import os
import subprocess
import sys
import tempfile
import zipfile


def run_openssl(args, cwd):
    subprocess.run(
        ["openssl"] + args,
        cwd=cwd,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def generate_crypto_fixtures(tmpdir):
    """Create valid self-signed, CA+leaf, EC, KeyUsage/EKU certs, keys, and CSR."""
    fixtures = {}

    # 1. Root CA (EC prime256v1, fast to generate) with KeyUsage + BasicConstraints.
    run_openssl(
        [
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
            "-days",
            "3650",
            "-subj",
            "/C=US/ST=CA/L=MountainView/O=OpenBMC/OU=Security/CN=RootCA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign,digitalSignature",
        ],
        tmpdir,
    )

    # 2. Second Root CA (distinct subject/serial) for multi-cert authority bundles.
    run_openssl(
        [
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:secp384r1",
            "-nodes",
            "-keyout",
            "ca2.key",
            "-out",
            "ca2.pem",
            "-days",
            "3650",
            "-subj",
            "/C=US/O=OpenBMC/CN=RootCA2",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
        tmpdir,
    )

    # 3. Server CSR + CA-signed leaf cert with all KeyUsage + EKU extensions.
    run_openssl(
        [
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            "server.key",
            "-out",
            "server.csr",
            "-subj",
            "/C=US/ST=CA/L=Austin/O=OpenBMC/OU=BMC/CN=bmc.local",
        ],
        tmpdir,
    )
    ext_path = os.path.join(tmpdir, "server.ext")
    with open(ext_path, "w") as f:
        f.write(
            "basicConstraints=CA:FALSE\n"
            "keyUsage=digitalSignature,nonRepudiation,keyEncipherment,"
            "dataEncipherment,keyAgreement,encipherOnly\n"
            "extendedKeyUsage=serverAuth,clientAuth,emailProtection,"
            "OCSPSigning,timeStamping,codeSigning\n"
            "subjectAltName=DNS:bmc.local,IP:127.0.0.1\n"
        )
    run_openssl(
        [
            "x509",
            "-req",
            "-in",
            "server.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-out",
            "server.pem",
            "-days",
            "365",
            "-extfile",
            ext_path,
        ],
        tmpdir,
    )

    # 4. Self-signed RSA cert + key (exercises RSA paths too).
    run_openssl(
        [
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            "rsa.key",
            "-out",
            "rsa.pem",
            "-days",
            "365",
            "-subj",
            "/C=US/O=OpenBMC/CN=rsa-server",
            "-addext",
            "keyUsage=digitalSignature,keyEncipherment",
            "-addext",
            "extendedKeyUsage=serverAuth,clientAuth",
        ],
        tmpdir,
    )

    for name in [
        "ca.pem",
        "ca.key",
        "ca2.pem",
        "server.pem",
        "server.key",
        "server.csr",
        "rsa.pem",
        "rsa.key",
    ]:
        with open(os.path.join(tmpdir, name), "rb") as f:
            fixtures[name] = f.read()

    # Corrupted-signature variant (flip a byte in the base64 signature body).
    bad_sig = bytearray(fixtures["server.pem"])
    end_idx = bad_sig.rfind(b"-----END CERTIFICATE-----")
    if end_idx > 20:
        pos = end_idx - 12
        bad_sig[pos] = ord("A") if bad_sig[pos] != ord("A") else ord("B")
    fixtures["bad_sig.pem"] = bytes(bad_sig)

    return fixtures


def write_zip(zip_path, entries):
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)


def main():
    out_dir = sys.argv[1]
    existing_corpus_dir = sys.argv[2]

    with tempfile.TemporaryDirectory() as tmpdir:
        fx = generate_crypto_fixtures(tmpdir)

        # --- 1. parse_cert_fuzzer_seed_corpus.zip ---
        parse_seeds = {}
        if os.path.isdir(existing_corpus_dir):
            for fname in sorted(os.listdir(existing_corpus_dir)):
                fpath = os.path.join(existing_corpus_dir, fname)
                if os.path.isfile(fpath):
                    with open(fpath, "rb") as f:
                        parse_seeds[fname] = f.read()

        parse_seeds["ca_ec.pem"] = fx["ca.pem"]
        parse_seeds["server_leaf.pem"] = fx["server.pem"]
        parse_seeds["ca_plus_leaf_chain.pem"] = fx["ca.pem"] + b"\n" + fx["server.pem"]
        parse_seeds["leaf_plus_ca_chain.pem"] = fx["server.pem"] + b"\n" + fx["ca.pem"]
        parse_seeds["rsa_self_signed.pem"] = fx["rsa.pem"]
        parse_seeds["bad_sig_chain.pem"] = fx["ca.pem"] + b"\n" + fx["bad_sig.pem"]
        parse_seeds["truncated_pem.pem"] = b"-----BEGIN CERTIFICATE-----\nMIIB"
        parse_seeds["empty.pem"] = b""
        write_zip(
            os.path.join(out_dir, "parse_cert_fuzzer_seed_corpus.zip"),
            parse_seeds,
        )

        # --- 2. cert_manager_fuzzer_seed_corpus.zip ---
        ca_bundle = fx["ca.pem"] + b"\n" + fx["ca2.pem"]
        server_combined = fx["server.pem"] + b"\n" + fx["server.key"]
        rsa_combined = fx["rsa.pem"] + b"\n" + fx["rsa.key"]

        mgr_seeds = {}
        # Authority: installAll -> inspect -> replaceAll -> replace -> delete_ -> deleteAll
        mgr_seeds["auth_install_replace_all"] = (
            bytes([0, 0x80, 5, 0, 6, 1, 4, 5, 3])
            + b"\x00".join([ca_bundle, fx["ca.pem"], fx["ca2.pem"], fx["rsa.pem"]])
        )
        # Authority: restore persisted trust_bundle + stale entries -> install -> deleteAll
        mgr_seeds["auth_restore_bundle"] = (
            bytes([0, 0x81, 4, 6, 2, 1, 3, 7])
            + b"\x00".join([ca_bundle, fx["ca.pem"], fx["rsa.pem"], fx["ca2.pem"]])
        )
        # Authority: restore individual certs + temp file cleanup -> duplicate install
        mgr_seeds["auth_restore_individual"] = (
            bytes([0, 0x02, 4, 2, 2, 4, 5, 6])
            + b"\x00".join([fx["ca.pem"], fx["ca.pem"], fx["ca2.pem"], fx["rsa.pem"]])
        )
        # Authority: non-directory installPath error path + malformed PEM
        mgr_seeds["auth_not_dir_and_bad_pem"] = (
            bytes([0, 0x03, 3, 0, 2, 7, 1])
            + b"\x00".join([b"-----BEGIN CERTIFICATE-----\nbad", fx["ca.pem"]])
        )
        # Server: install combined cert+key -> populateProperties -> replace -> delete
        mgr_seeds["server_combined_lifecycle"] = (
            bytes([1, 0x80, 5, 0, 2, 1, 5, 3, 4])
            + b"\x00".join([server_combined, fx["server.pem"], rsa_combined, fx["ca.pem"]])
        )
        # Server: cert without private key + privkey.pem present -> checkAndAppendPrivateKey
        mgr_seeds["server_append_privkey"] = (
            bytes([1, 0x01, 5, 0, 2, 6, 7, 8, 3])
            + b"\x00".join([fx["server.key"], fx["server.pem"], fx["rsa.pem"], rsa_combined])
        )
        # Server: cert without private key and NO privkey.pem -> NotAllowed, then
        # inotify Watch callback creating cert from empty state + updating existing cert
        mgr_seeds["server_watch_and_missing_key"] = (
            bytes([1, 0x00, 5, 0, 7, 7, 8, 4, 3])
            + b"\x00".join([fx["server.pem"], server_combined, rsa_combined])
        )
        # Client: pre-populated cert.pem restore + replace with mismatched key
        mgr_seeds["client_restore_and_mismatch"] = (
            bytes([2, 0x83, 4, 1, 2, 0, 3, 4])
            + b"\x00".join(
                [
                    fx["server.key"],
                    server_combined,
                    fx["rsa.pem"] + b"\n" + fx["server.key"],
                    rsa_combined,
                ]
            )
        )
        # Authority: limit exceeded (>10 certs), installAll when non-empty, missing file, dup replace
        mgr_seeds["auth_limits_and_errors"] = (
            bytes([0, 0x00, 5, 0, 0, 7 | 0x08, 2, 4, 0])
            + b"\x00".join(
                [
                    b"\n".join([fx["ca.pem"]] * 11),
                    ca_bundle,
                    fx["ca.pem"],
                    fx["ca2.pem"],
                ]
            )
        )
        # Round-trip authority installAll -> replaceAll -> restart/restore
        mgr_seeds["auth_roundtrip_restore"] = (
            bytes([3, 0x80, 1, 0])
            + b"\x00".join([ca_bundle, fx["ca.pem"] + b"\n" + fx["rsa.pem"], fx["ca.pem"]])
        )
        write_zip(
            os.path.join(out_dir, "cert_manager_fuzzer_seed_corpus.zip"),
            mgr_seeds,
        )

        # --- 3. csr_and_ca_fuzzer_seed_corpus.zip ---
        csr_fields = b"\x00".join(
            [
                b"DNS:bmc.local",       # 0: altName
                b"secretpass",          # 1: challengePassword
                b"Austin",              # 2: city
                b"bmc.openbmc.org",     # 3: commonName
                b"Admin",               # 4: contactPerson
                b"US",                  # 5: country
                b"admin@openbmc.org",   # 6: email
                b"Jane",                # 7: givenName
                b"JD",                  # 8: initials
                b"OpenBMC",             # 9: organization
                b"Firmware",            # 10: organizationalUnit
                b"Texas",               # 11: state
                b"Doe",                 # 12: surname
                b"bmc-host",            # 13: unstructuredName
                b"UNKNOWN",             # 14: customAlgo
                b"prime256v1",          # 15: customCurve
                b"CustomUsage",         # 16: customKeyUsage
                b"IP:127.0.0.1",        # 17: altName2
            ]
        )

        csr_seeds = {}
        # Mode 0: EC prime256v1 CSR with all fields & KeyUsages + overwrite + failure readback
        csr_seeds["csr_gen_ec_full"] = (
            bytes([0, 0, 1, 0, 1, 0xFF, 0x7F, 0x06]) + csr_fields
        )
        # Mode 0: Default EC curve (empty algo, empty curve)
        csr_seeds["csr_gen_ec_default"] = (
            bytes([0, 1, 0, 0, 0, 0x03, 0x01, 0x00]) + csr_fields
        )
        # Mode 0: RSA 2048 CSR using cached .rsaprivkey.pem
        csr_seeds["csr_gen_rsa_2048"] = (
            bytes([0, 2, 1, 0, 0, 0x45, 0x00, 0x02]) + csr_fields
        )
        # Mode 0: RSA invalid bit length + unsupported algo
        csr_seeds["csr_gen_rsa_bad_bits"] = (
            bytes([0, 2, 1, 2, 0, 0x01, 0x00, 0x00]) + csr_fields
        )
        csr_seeds["csr_gen_bad_algo"] = (
            bytes([0, 3, 2, 0, 5, 0x00, 0x00, 0x01]) + csr_fields
        )
        # Mode 1: Direct CSR::csr() on valid PEM CSR, corrupt CSR, and missing CSR
        csr_seeds["csr_read_valid"] = bytes([1, 0x00]) + fx["server.csr"]
        csr_seeds["csr_read_corrupt"] = bytes([1, 0x00]) + b"-----BEGIN CERTIFICATE REQUEST-----\nBAD"
        csr_seeds["csr_read_missing"] = bytes([1, 0x01])
        csr_seeds["csr_read_failure_status"] = bytes([1, 0x02]) + fx["server.csr"]
        # Mode 2: bmc-vmi-ca CACertMgr signCSR / empty / oversized / erase / deleteAll
        csr_seeds["ca_mgr_lifecycle"] = (
            bytes([2, 6, 0, 0, 1, 2, 3 | (1 << 3), 4, 0])
            + b"\x00".join([fx["server.csr"], b"csr-payload-2"])
        )
        # Mode 3: CLI argument.cpp valid authority/server/client/invalid/help
        csr_seeds["cli_authority"] = bytes([3]) + b"\x00".join(
            [b"-t", b"authority", b"-e", b"ldap", b"-p", b"/tmp/certs", b"-u", b"nslcd.service"]
        )
        csr_seeds["cli_server"] = bytes([3]) + b"\x00".join(
            [b"--type", b"server", b"--endpoint", b"https", b"--path", b"/tmp/cert.pem"]
        )
        csr_seeds["cli_client"] = bytes([3]) + b"\x00".join(
            [b"-t", b"client", b"-e", b"ldap", b"-p", b"/tmp/client.pem"]
        )
        csr_seeds["cli_invalid"] = bytes([3]) + b"\x00".join(
            [b"-t", b"bogus", b"-e", b"https", b"-p", b"/tmp/cert.pem"]
        )
        csr_seeds["cli_help"] = bytes([3]) + b"--help"

        write_zip(
            os.path.join(out_dir, "csr_and_ca_fuzzer_seed_corpus.zip"),
            csr_seeds,
        )


if __name__ == "__main__":
    main()
