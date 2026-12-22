## 2.26.0 (2026-12-22)

* Added ECC/RSA support for PKCS11 through OpenSSL Provider interface
* Upgraded submodule to v5.8.3, Migrate the mbedtls support to mbedtls4.x
* Updated the test scripts to use ECC384 as default 
* Added example to use Trust M on Nginx server side

## 2.25.0 (2025-01-23)

* Added RSA support for PKCS11 tools and OpenSSL Engine interface
* Added ECC256 support for PKCS11 through OpenSSL Engine interface

## 2.24.0 (2024-08-21)
* Fixed the GPIO issue for the latest RPI OS Kernel 6.6 by using libgpiod
* Fixed segmentation fault for sign and verify functions under error conditions

## 2.23.0 (2024-06-24)
* Update README.md and images
* Update/adjust repository to adapt to hostlib v5.0.0
* Fix submodule and installation scripts
* AWS Python examples improvement and release mode codes updates
* Added a release script
* Added Blackduck scan via GitLab CI
* First release 2.x
