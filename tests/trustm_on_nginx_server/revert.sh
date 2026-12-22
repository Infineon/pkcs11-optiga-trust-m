#!/bin/bash

# SPDX-FileCopyrightText: 2026 Infineon Technologies AG
#
# SPDX-License-Identifier: MIT


# Copy the original config into nginx folder
echo "=================================================="
echo "Reverting the Nginx config"
echo "=================================================="
sudo mkdir -p /etc/nginx/sites-enabled
sudo cp nginx_default_site.conf /etc/nginx/sites-enabled/default
sudo cp nginx_main.conf /etc/nginx/nginx.conf