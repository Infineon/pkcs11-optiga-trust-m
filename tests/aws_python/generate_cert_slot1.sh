#!/bin/bash

# SPDX-FileCopyrightText: 2026 Infineon Technologies AG
# SPDX-FileCopyrightText: SPDX-FileCopyrightText: 2026 Infineon Technologies AG
#
# SPDX-License-Identifier: MIT

CA_KEY="certificates/OPTIGA_Trust_M_Infineon_Test_CA_Key.pem"
CA_CERT="certificates/OPTIGA_Trust_M_Infineon_Test_CA.pem"

chmod +x pd

echo "-----> "
if [ -e $CA_KEY ]
then
	if ! openssl ec -in $CA_KEY -noout -text 2>/dev/null | grep -q secp521r1
	then
		echo "Existing Test CA key is not ECC P-521. Remove $CA_KEY and $CA_CERT, then run again."
		exit 1
	fi
	echo "TEST CA key ok"
else
	if [ ! -d certificates ]
	then
	mkdir certificates
	fi
	echo "Generate Test CA Key"
	openssl ecparam -out $CA_KEY -name secp521r1 -genkey
	echo "Generate Test CA Certificate"
	openssl req -new -x509 -sha512 -days 3650 -key $CA_KEY -subj "/CN=Infineon OPTIGA(TM) Trust M Test CA/O=Infineon Technologies AG/OU=OPTIGA(TM)/C=DE" -out $CA_CERT
fi


set -e

echo "-----> Generate Dummy ECC Private Key"
openssl ecparam -out certificates/dummy_privkey.pem -name secp384r1 -genkey

echo "Server1:-----> Generate CSR"
openssl req -new -sha384 -key certificates/dummy_privkey.pem -subj /CN=TrustM_Dev1/O=Infineon/C=SG -out certificates/dummy_csr.csr

echo "Server1:-----> Generate Server certificate by using CA"

./pd --keypairgen --slot 1 --key-type EC:secp384r1

./pd --slot 1 --label PubKey --read-object --type data --output-file certificates/pubkey.der
xxd certificates/pubkey.der

openssl ec -inform DER  -pubin -in certificates/pubkey.der -outform PEM -out certificates/pubkey.pem
cat certificates/pubkey.pem

openssl x509 -req -sha384 -in certificates/dummy_csr.csr -force_pubkey certificates/pubkey.pem -CA $CA_CERT -CAkey $CA_KEY -CAcreateserial -out certificates/mycert1.pem

openssl x509 -in certificates/mycert1.pem -text
