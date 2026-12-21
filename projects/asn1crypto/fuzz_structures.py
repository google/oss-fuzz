#!/usr/bin/python3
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
"""Fuzzes high-level asn1crypto structures (X.509, keys, CRL, CMS, OCSP...).

Each input is loaded as every supported top-level type, then fully decoded
via .native, re-encoded via .dump(force=True) and inspected through the
type's convenience properties. Inputs may be DER or PEM.
"""

import sys
import traceback

import atheris

with atheris.instrument_imports():
  from asn1crypto import cms, crl, csr, keys, ocsp, pem, pkcs12, tsp, x509

# Top-level types and the properties worth exercising on each of them.
STRUCTURES = [
    (x509.Certificate, [
        'subject', 'issuer', 'serial_number', 'signature_algo', 'hash_algo',
        'public_key', 'not_valid_before', 'not_valid_after',
        'critical_extensions', 'key_usage_value', 'extended_key_usage_value',
        'subject_alt_name_value', 'basic_constraints_value',
        'name_constraints_value', 'certificate_policies_value',
        'authority_key_identifier', 'crl_distribution_points', 'ocsp_urls',
        'valid_domains', 'valid_ips', 'ca', 'max_path_length', 'self_signed'
    ]),
    (crl.CertificateList, [
        'issuer', 'critical_extensions', 'crl_number_value',
        'issuing_distribution_point_value', 'authority_key_identifier',
        'issuer_cert_urls', 'delta_crl_distribution_points'
    ]),
    (csr.CertificationRequest, []),
    (keys.PrivateKeyInfo, ['algorithm', 'curve', 'hash_algo', 'bit_size']),
    (keys.PublicKeyInfo, ['algorithm', 'curve', 'hash_algo', 'bit_size']),
    (keys.RSAPrivateKey, []),
    (keys.ECPrivateKey, []),
    (cms.ContentInfo, []),
    (ocsp.OCSPRequest, ['critical_extensions', 'nonce_value']),
    (ocsp.OCSPResponse, ['critical_extensions', 'nonce_value',
                         'basic_ocsp_response', 'response_data']),
    (tsp.TimeStampReq, []),
    (tsp.TimeStampResp, []),
    (pkcs12.Pfx, []),
]


# Known asn1crypto bugs that the seed corpus triggers right away, keyed by
# exception type and the function that raises it. Without this the fuzzer
# could not get past its own seeds. Remove once fixed upstream:
# - bit_size raises UnboundLocalError for X25519/X448/Ed25519/Ed448 keys
# - keys with an unknown algorithm OID raise KeyError
KNOWN_ISSUES = {
    (UnboundLocalError, 'bit_size'),
    (KeyError, '_private_key_spec'),
    (KeyError, '_public_key_spec'),
}


def is_known_issue(exception):
  raised_in = traceback.extract_tb(exception.__traceback__)[-1].name
  return (type(exception), raised_in) in KNOWN_ISSUES


def fuzz_structure(spec, properties, der):
  try:
    value = spec.load(der)
    value.native
    value.dump(force=True)
  except ValueError:
    # asn1crypto reports malformed or mismatched encodings this way.
    return
  except (UnboundLocalError, KeyError) as e:
    if not is_known_issue(e):
      raise
    return

  for name in properties:
    try:
      getattr(value, name)
    except ValueError:
      pass
    except (UnboundLocalError, KeyError) as e:
      if not is_known_issue(e):
        raise


def TestOneInput(data):
  if pem.detect(data):
    try:
      _, _, data = pem.unarmor(data)
    except ValueError:
      return

  for spec, properties in STRUCTURES:
    fuzz_structure(spec, properties, data)


def main():
  atheris.Setup(sys.argv, TestOneInput)
  atheris.Fuzz()


if __name__ == '__main__':
  main()
