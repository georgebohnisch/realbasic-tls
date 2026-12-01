# Mozilla CA data, 2026-11-05 refresh (staged locally; not released)

This trust-data component derives from Mozilla NSS and is made available
under Mozilla Public License 2.0. The included MPL-2.0.txt is Mozilla's
canonical plain text, and the original source notice is retained in
certdata.txt. The generated C and H identify MPL-2.0. The original helper
compare_anchors.py is separately under the project's MIT terms, reproduced
in MIT-compare-helper.txt. These are not terms for proprietary SDKs or
linked vendor runtimes, and not a release-rights determination.

- cURL archive: https://curl.se/docs/caextract.html .
- Dated source input: https://curl.se/ca/cacert-2026-11-05.pem .
- Publisher checksum: https://curl.se/ca/cacert-2026-11-05.pem.sha256 .
- Corresponding original Mozilla NSS certdata.txt: Firefox release tree
  [7ff62457dcf126523608e2f4b90d232d49d58185](https://github.com/mozilla-firefox/firefox/blob/7ff62457dcf126523608e2f4b90d232d49d58185/security/nss/lib/ckfw/builtins/certdata.txt).
- License: https://www.mozilla.org/en-US/MPL/2.0/ . The upstream certdata
  header and cURL extraction page specify MPL-2.0 separately from the
  macTLS-authored MIT code. This bundle omits Firefox constraints outside
  the certificates. Bare BearSSL trust anchors carry subject/key and a
  CA flag, not expiry/distrust dates or browser policies.

SOURCE-MANIFEST.json identifies approval-review source, code and notices
to be made available together for the exact table if eventually cleared
for distribution. The binary package notice must tell recipients how to
obtain that corresponding source. This private copy has not been uploaded;
do not claim that a public source location already exists.
