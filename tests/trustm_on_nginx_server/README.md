<!--
SPDX-FileCopyrightText: 2026 Infineon Technologies AG
SPDX-License-Identifier: MIT
-->
# Nginx Server Certificate using OPTIGA™ Trust M (via PKCS#11)

## Overview
This example shows how to configure an **Nginx** web server to use the **Infineon OPTIGA™ Trust M** secure element for its server certificate and private key.

Private key operations, such as signing during the TLS handshake, are performed inside the OPTIGA™ Trust M. Nginx accesses the secure element through OpenSSL's **PKCS#11 engine** or **PKCS#11 provider**.

This example uses a **Raspberry Pi** with **OPTIGA™ Trust M**.

## Prerequisites
Before you begin, make sure that:
- The OPTIGA™ Trust M module is connected.
- OpenSSL and a PKCS#11 engine or provider (such as `libp11`) are installed and configured.
- Nginx is installed and available on your `PATH`. To install it, run `sudo apt install -y nginx`.
- You have permission to manage services and bind to port `443`. Depending on your system, you may need to use `sudo`.
- If you plan to use the PKCS#11 provider, You need to install Nginx 1.29 or later.

## Setup
Navigate to the [engine folder](openssl_engine) or the [provider folder](openssl_provider), depending on which PKCS#11 interface you plan to use.

First, run this script to stop any Nginx server that is using the Trust M:
```shell
./step0_stop_nginx.sh
```
> **Note:** This example assumes Nginx is dedicated to the Trust M. If you use Nginx for other purposes, stop the Nginx master process that is using the Trust M.

Next, run this script to generate the key pair and extract the certificate and public key used for the TLS connection:
```shell
./step1_setup_e0f1.sh
```

Then, start Nginx:
```shell
./step2_start_server_e0f1.sh
```

## Testing the Server
Once Nginx is running, use the provided script to send an HTTPS request with `curl` and verify the Trust M-backed TLS connection:
```shell
./step3_curl_test.sh
```
If the configuration is correct, the verbose output shows a successful TLS handshake followed by the server's HTTP response.

To inspect the certificate served by Nginx and verify it against the expected certificate, run:
```shell
openssl s_client \
  -connect 127.0.0.1:443 \
  -showcerts \
  -CAfile ../certificates/Nginx_CA_cert.pem
```

## Troubleshooting
- The Trust M remains in use by Nginx until the server stops. To release it for other tasks, stop the Nginx service. Run `pgrep nginx` to find its process ID, then stop the relevant process with `sudo kill {id}`, or use the `step0_stop_nginx.sh` script.
- The setup script modifies Nginx's configuration under `/etc/nginx`. This can cause reboot-related issues if the shared mutex file in `/dev/shm` becomes owned by `root`. After stopping Nginx, run `revert.sh` to restore the configuration, or remove the mutex file with `sudo rm -f /dev/shm/trustm-mutex`.
- On Raspberry Pi, `systemd` starts Nginx automatically at boot by default. This can cause the root-owned shared mutex issue described above. To prevent Nginx from starting at boot, run `sudo systemctl disable nginx`.