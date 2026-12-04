<!--
SPDX-FileCopyrightText: 2026 Linutronix GmbH

SPDX-License-Identifier: 0BSD
-->

# Key management workflow

This walkthrough generates production signing keys with their certificates,
signs with them and retires a key after use.

The walkthrough uses the local SoftHSM token as an example. Any PKCS#11
token works the same way. For a real token, skip "Preparation". Pass
`--token`/`--pin-source` to `opensighub setup genkey` instead.

## Preparation

Enroll a PKCS#11 token. Reference it in `config.yaml`. For testing, use the
local SoftHSM token:

```
opensighub setup softhsm
```

## Built-in CA

opensighub creates a CA key and issues the certificates of new keys with it:

```
opensighub setup genkey --key-id myca --ca
opensighub setup genkey --key-id myos1 --issuer myca --use-for swu,uefi
```

## External CA

Here the certificate of the key comes from an external CA.

### 1. Generate a key

`opensighub setup genkey` generates a key on the token and a self-signed
placeholder certificate, then registers both in `config.yaml`.

`--use-for` assigns the key to one or more purposes. This example uses one
key for both swupdate and UEFI signing:

```
opensighub setup genkey --key-id myos1 --type rsa --use-for swu,uefi
Key 'myos1' with self-signed certificate created on token 'opensighub-local'.
Key 'myos1' assigned to swu, uefi.
Configuration /home/user/.config/opensighub/config.yaml updated.
```

### 2. Generate a certificate signing request

```
opensighub setup csr --purpose codeSigning --common-name "myos" myos1
CSR for key 'myos1' written to myos1.csr.
```

### 3. Get the CSR signed

Submit `myos1.csr` to the CA. To test the workflow without a real CA,
create an ad-hoc one with OpenSSL:

```
openssl genrsa -out ca.key 4096
openssl req -x509 -new -key ca.key -days 3650 -subj "/CN=Test CA/" -out ca.crt
openssl x509 -req -in myos1.csr -CA ca.crt -CAkey ca.key \
    -CAcreateserial -days 3650 -out myos1.pem
```

### 4. Import the issued certificate

`opensighub setup importcert` checks that the certificate contains the public
key of the given key.

The imported certificate replaces the self-signed placeholder from step 1.
Confirm the overwrite:

```
opensighub setup importcert myos1 myos1.pem
opensighub: overwrite 'certificate for key 'myos1' on token 'opensighub-local'' (y/n)? y
Importing certificate for key 'myos1'
Certificate imported for key 'myos1'.
```

## Sign

opensighub selects a signer key by use-case association. Since the key was
generated with `--use-for uefi`, `opensighub efibinarysign` uses it and its
certificate automatically.

```
opensighub efibinarysign bootx64.efi
opensighub: overwrite '/home/user/bootx64.efi' (y/n)? y
Sign UEFI binary /home/user/bootx64.efi
```

## Retire the key

Delete the key and its certificate from the token once it expires or is no
longer needed:

```
opensighub setup delkey myos1
Certificate 'myos1' deleted from opensighub-local.
Key 'myos1' deleted from opensighub-local.
Configuration /home/user/.config/opensighub/config.yaml updated.
```
