#!/bin/bash

# SPDX-FileCopyrightText: 2026 Infineon Technologies AG
#
# SPDX-License-Identifier: MIT

# Use with Caution
# check whether the Nginx process is the one you intend to terminate before starting your own instance
NGINX_PID=$(pgrep -o nginx || true)
if [ -n "$NGINX_PID" ]
then
    echo "=================================================="
    echo "Stop current running nginx"
    echo "=================================================="
    sudo kill -QUIT $NGINX_PID
fi
