The armor's vectors (RFC 7468, "Textual Encodings of PKIX, PKCS, and CMS Structures").

rfc7468-figure-NN-<name>.pem: the examples of RFC 7468, copied from the RFC's text
(https://www.rfc-editor.org/rfc/rfc7468.txt), Figures 6 and 8 to 15, each the strict
form of section 3 (lines of 64 characters, a line feed after each); Figure 7, a
certificate with explanatory text before its BEGIN line, which the strict form refuses.

rfc7468-figure-NN-<name>.der: the bytes of each example's payload, decoded by
OpenSSL 4.1.0 from the RFC's base64, each checked to parse as DER:

    sed '1d;$d' rfc7468-figure-NN-<name>.pem | tr -d '\n' | openssl base64 -d -A > rfc7468-figure-NN-<name>.der
    openssl asn1parse -inform DER -in rfc7468-figure-NN-<name>.der -noout

openssl-*.pem: PEM files OpenSSL wrote (PEM_write_bio), each with its command line in the
.txt file of the same name.
