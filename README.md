# Erce – The Easy Rest Client for EJBCA 
[![Discuss](https://img.shields.io/badge/discuss-ejbca-ce?style=flat)](https://github.com/Keyfactor/ejbca-ce/discussions) 

Erce is a fully FOSS REST Client for EJBCA. Its purpose is to act as a REST-based alternative to the EJBCA CLI and other enrollment protocols such as SCEP and CMP in environments where the UI is not available/optimal, but also to allow for further scripting by branching and extending this implementation. Erce is compatible with EJBCA 7.9.0.1 and later, though the latest released version is recommended for full endpoint support. 

Erce contains support for both CE and EE endpoints, as well as a built in stress test to measure performance and throughput. 

## Get started 

Erce is a fully self-contained Gradle project. To build:

1. Check out a local branch 
2. Build and package using Gradle
```
./gradlew build
```
3. Run the resulting .jar file with the --help flag to see the available commands. 

```
java -jar build/erce-x.y.x.jar --help
```
An example command can looks like:

```
java -jar build/erce-2.10.1.jar enroll genkeys --authkeystore /opt/ejbca/p12/superadmin.p12 --authkeystorepass **** --trust-authkeystore-chain --endentityprofile "Server" --certificateprofile "Server" --ca ServerCA --subjectaltname "dnsName=test-erces-01.test"  --hostname localhost --destination ./certs --subjectdn "C=SE,O=Keyfactor Community,CN=test-erces-01.test" --username test-erces-01.test -p --keyalg EC --keyspec P-256 --verbose
```

### TLS verification

Erce verifies the EJBCA server's TLS certificate, and the hostname given with `--hostname` must match a name in that certificate. These options decide which CAs are trusted to issue the server certificate:

| Option | Trusted CAs |
|---|---|
| *(none)* | The JVM's default trust store (`cacerts`, or the file set with `-Djavax.net.ssl.trustStore`) |
| `--truststore <file>` | The CA certificates in the file: PKCS#12, JKS, or a PEM file with one or more certificates. Add `--truststorepass <password>` (or `--truststorepass file:<path>`) if the file needs a password |
| `--trust-authkeystore-chain` | The CA certificates in the `--authkeystore` file. For an admin keystore downloaded from EJBCA this is usually the ManagementCA, which often also issues the server certificate |

`--truststore` and `--trust-authkeystore-chain` can be used together. Then the CAs from both are trusted.

Many EJBCA servers use a certificate from a private CA such as the ManagementCA. Such a CA is not in the JVM's default trust store, so with no option the connection fails. To fix it, use `--trust-authkeystore-chain`, or export the CA certificate in PEM format (it can be downloaded from *CA Functions* in the EJBCA admin UI) and pass it with `--truststore`:

```
java -jar build/erce-2.10.1.jar status --authkeystore /path/to/admin.p12 --authkeystorepass **** --truststore /path/to/ManagementCA.pem --hostname ejbca.example.com:8443
```

`--insecure` turns off verification of the server's certificate: any certificate is accepted, for any hostname, so you can also connect through a tunnel or by IP address. Anyone on the network path can then read and change everything Erce sends and receives. Use it only for testing. A warning is printed on every run, and `--insecure` can't be combined with the other options.

> **Changed in 2.0.0:** earlier versions accepted any server certificate. Scripts against a server whose certificate is not in the JVM trust store need one of the options above.

## Supported Endpoints
- `{resource}/status` for every REST resource that has one, with the `status` command (see below)
- /v1/ca_management
  - /v1/ca_management/{ca_name}/deactivate
  - /v1/ca_management/{ca_name}/activate
- v1/ca
  - v1/ca/{subject_dn}/certificate/download
  - v1/ca/{issuer_dn}/getLatestCrl (`ca downloadcrl`, see below)
  - /v1/ca/{issuer_dn}/createcrl
  - v1/ca/{issuer_dn}/importcrl (`ca importcrl`, see below)
  - v1/ca/{issuer_dn}/generatecsr (`ca generatecsr`, see below)
- v1/certificate
  - v1/certificate/pkcs10enroll
  - v1/certificate/enroll (`certificate enroll`)
  - v1/certificate/certificaterequest (`certificate request`)
  - v1/certificate/enrollkeystore (`certificate enrollkeystore`)
  - v1/certificate/{request_id}/finalize (`certificate finalize`)
  - v1/certificate/{issuer_dn}/{certificate_serial_number}/revocationstatus (`certificate revocationstatus`)
  - v1/certificate/{issuer_dn}/{certificate_serial_number}/revoke
  - v1/certificate/expire (`certificate expiring`)
- v2/certificate
  - v2/certificate/count
  - v2/certificate/search (`certificate search`)
  - v2/certificate/profile/{profile_name} (`certificate profile`)
  - v2/certificate/{issuer_dn}/{certificate_serial_number}/keyrecover (`certificate keyrecover`)
  - v2/certificate/{issuer_dn}/keyimport (`certificate keyimport`)
  - v2/certificate/import (`certificate import`)
  - v2/certificate/enrollcompositekem (`certificate enrollcompositekem`)
- v1/approval (see Approvals below)
  - v1/approval/search (`approval search`)
  - v1/approval/{request_id} (`approval get`)
  - v1/approval/{request_id}/status (`approval status`)
  - v1/approval/{request_id}/process (`approval process`)
- v1/configdump (see Configuration (ConfigDump) below, EJBCA Enterprise only)
  - v1/configdump GET and POST (`configdump export`, `configdump import`)
  - v1/configdump/{type} (`configdump export --type`)
  - v1/configdump/{type}/{setting} (`configdump export --type --setting`)
  - v1/configdump/configdump.zip GET and POST (`configdump export --zip`, `configdump import --zip`)
- v1/cryptotoken (see Crypto tokens below, EJBCA Enterprise only)
  - v1/cryptotoken/{cryptotoken_name}/activate (`cryptotoken activate`)
  - v1/cryptotoken/{cryptotoken_name}/deactivate (`cryptotoken deactivate`)
  - v1/cryptotoken/{cryptotoken_name}/generatekeys (`cryptotoken generatekeys`)
  - v1/cryptotoken/{cryptotoken_name}/{key_pair_alias}/removekeys (`cryptotoken removekeys`)
- v1/endentity (see End entities below, EJBCA Enterprise only)
  - v1/endentity (`endentity add`)
  - v1/endentity/edit (`endentity edit`)
  - v1/endentity/{endentity_name}/setstatus (`endentity setstatus`)
  - v1/endentity/{endentity_name}/revoke (`endentity revoke`)
  - v1/endentity/{endentity_name} DELETE (`endentity delete`)
- v2/endentity (EJBCA Enterprise only)
  - v2/endentity/search (`endentity search`)
  - v2/endentity/profiles/authorized (`endentity profiles`)
  - v2/endentity/profile/{endentity_profile_name} (`endentity profile`)
- v1/system
  - v1/system/service/{service_name}/run (`system service run`, see below)
- v1/ssh (see SSH below, EJBCA Enterprise only)
  - v1/ssh/{ca_name}/pubkey (`ssh pubkey`)
  - v1/ssh/certificaterequest (`ssh enroll`)
- v1/acme (see ACME below, EJBCA Enterprise only)
  - v1/acme/deleteaccounts (`acme deleteaccounts`)

Where EJBCA has an endpoint in both v1 and v2, such as certificate and end entity search, Erce uses only the v2 one.

> **Changed in 2.8.1:** the commands below used to exit with code 0 when they failed, so check scripts that relied on that.
> - `ca activate`, `ca deactivate`, `ca downloadcert`, `ca downloadcrl`, `ca createcrl`, `ca listcas`, `certificate count`, `enroll genkeys` and `enroll withkeys` now exit with a non-zero code when EJBCA answers with an error.
> - `revoke`, `enroll genkeys`, `enroll withkeys`, `ca activate` and `ca deactivate` now exit with a non-zero code, and print the approval request ID, when EJBCA answers that the request is waiting for approval.
> - `stress` exits with a non-zero code when no certificate was issued or, when revoking, none was revoked, and `ocspstress` when no request succeeded.
>
> In the same commands, CA names and DNs with a space now work (they were sent with a `+`), `ca downloadcrl --index` reaches EJBCA, and a password prompt (`-akp`, `-p`) without a console gives an error instead of an exception.
>
> `enroll genkeys` now writes the PKCS#12 readable only by its owner. If the enrollment is waiting for approval, it writes the generated private key to `<username>-key.pem` (unencrypted PKCS#8, readable only by its owner), since the certificate that `certificate finalize` returns after the approval belongs to that key.

### Status

`status` checks one REST resource and prints its status, the REST resource version and the EJBCA version. Choose the resource with `--resource`. Without it, `v2/certificate` is checked, as before 2.2.0:

```
java -jar build/erce-2.10.1.jar status --resource v1/cryptotoken --authkeystore /path/to/admin.p12 --authkeystorepass **** --truststore /path/to/ManagementCA.pem --hostname ejbca.example.com:8443
```

The resources are `v1/acme`, `v1/approval`, `v1/ca`, `v1/ca_management`, `v1/certificate`, `v2/certificate`, `v1/coap`, `v1/configdump`, `v1/cryptotoken`, `v1/endentity`, `v2/endentity` and `v1/ssh`. Which ones a server has depends on the EJBCA edition and which REST resources are enabled. If the resource is not available, `status` prints EJBCA's error and exits with a non-zero code. Add `--json` to print EJBCA's raw JSON response instead.

> **Changed in 2.2.0:** `status` used to exit with code 0 even when the request failed.

### Downloading a CRL

`ca downloadcrl` writes the latest CRL of a CA, in DER format, to `<issuer DN>.crl` in `--destination` (the current directory if left out). In the file name, every character except letters, digits, spaces and `. , = _ + -` is replaced with `_`, so the file is always written inside the destination directory. For example, `--issuerdn "CN=Example CA,O=AT&T,C=SE"` gives `CN=Example CA,O=AT_T,C=SE.crl`.

With `--index` above 0, for a partitioned CRL, the file name ends in `_partition<index>.crl`, and with `--delta` in `_delta.crl` (`_partition<index>_delta.crl` with both), so the CRLs of one CA do not overwrite each other.

> **Changed in 2.8.1:** `--index` was not sent to EJBCA before, so it always gave the same CRL. A delta CRL used to be written to `<issuer DN>.crl`, and is now written to `<issuer DN>_delta.crl`.

> **Changed in 2.2.0:** earlier versions used the issuer DN as the file name unchanged, so a DN containing `/` or `..` could write outside `--destination`, and DNs with characters such as `&`, `(` or `'` now give a different file name.

### Importing a CRL

`ca importcrl` imports a CRL for a CA that EJBCA knows, for example an external CA whose CRLs are issued elsewhere. The CRL file can be DER or PEM; Erce sends it to EJBCA as DER. `--partition` chooses the CRL partition (default 0). EJBCA rejects a CRL that is not issued by the `--issuerdn` CA, or whose CRL number is not higher than that of the last CRL it has for that partition. Write `--issuerdn` exactly as EJBCA shows it: the same DN in another order, such as OpenSSL's `C=SE,O=Example,CN=...`, is reported as a CA that does not exist.

```
java -jar build/erce-2.10.1.jar ca importcrl --issuerdn "CN=Example External CA,O=Example,C=SE" --crl ./external.crl --authkeystore /path/to/admin.p12 --authkeystorepass **** --truststore /path/to/ManagementCA.pem --hostname ejbca.example.com:8443
```

### Creating a CSR for a CA

`ca generatecsr` makes a CA create a certificate signing request, for example to have it certified by an external CA or to renew it. `--keypair` is the alias of a key pair in the CA's crypto token, or `GENERATE_NEW` for a new key pair with the same key specification as the current signing key. `--chain` optionally gives a PEM file with the chain of the CA that will sign the request. The request is written to `<issuer DN>_csr.der` (or `.pem` with `--format PEM`) in `--destination`, with the same file name rules as `ca downloadcrl`.

This is not a read-only call: the administrator needs the access rule to renew CAs, the key pair becomes the CA's next signing key, and the `--chain` certificates are stored with the CA.

```
java -jar build/erce-2.10.1.jar ca generatecsr --issuerdn "CN=Example Sub CA,O=Example,C=SE" --keypair GENERATE_NEW --format PEM --destination ./csr --authkeystore /path/to/admin.p12 --authkeystorepass **** --truststore /path/to/ManagementCA.pem --hostname ejbca.example.com:8443
```

### Running a service

`system service run` runs an EJBCA service once, outside its schedule, for example a CRL updater. It exits with a non-zero code if the service does not exist, fails, or does nothing because there is nothing to do or it is already running, and prints EJBCA's message saying which.

```
java -jar build/erce-2.10.1.jar system service run --name "Daily CRL Updater" --authkeystore /path/to/admin.p12 --authkeystorepass **** --truststore /path/to/ManagementCA.pem --hostname ejbca.example.com:8443
```

### Certificates

The `certificate` commands cover the v1 and v2 certificate REST resources. Run `java -jar build/erce-2.10.1.jar certificate <command> --help` for all options of a command.

| Command | What it does |
|---|---|
| `certificate enroll` | Enroll with your own certificate request (`--requestfile`), creating the end entity if it does not exist |
| `certificate request` | Enroll an existing end entity with your own certificate request |
| `certificate enrollkeystore` | Have EJBCA generate the keys and a keystore for an existing end entity |
| `certificate enrollcompositekem` | Enroll an existing end entity for a composite ML-KEM certificate from separate ML-KEM and traditional public keys |
| `certificate finalize` | Finalize an enrollment after its approval request (`--requestid`) has been approved |
| `certificate revocationstatus` | Check whether a certificate is revoked |
| `certificate expiring` | List the certificates that expire within `--days` days |
| `certificate search` | Search for certificates by username, subject, CA, profile, status or dates |
| `certificate profile` | Show what a certificate profile allows |
| `certificate keyrecover` | Mark a certificate for key recovery |
| `certificate keyimport` | Import a PKCS#12 keystore, so that a CA takes over management of its key |
| `certificate import` | Import an already issued certificate, as `ca importcert` in the EJBCA CLI does |

For example, to enroll an existing end entity with a CSR:

```
java -jar build/erce-2.10.1.jar certificate request --requestfile ./server.csr --username server01 -p --ca ServerCA --includechain --destination ./certs --authkeystore /path/to/admin.p12 --authkeystorepass **** --truststore /path/to/ManagementCA.pem --hostname ejbca.example.com:8443
```

The enrollment commands write the certificate to `<username>.pem` (`certificate finalize` uses `request-<request ID>`), PKCS#7 to `.p7b`, and keystores to `.p12`, `.jks` or `.bcfks` in `--destination`. With `--includechain`, or for keystores, the CA chain goes to `<username>-chain.pem`. Files with a private key are created readable only by their owner, where the file system supports POSIX permissions.

`search` sends one criterion per option, and a certificate must match all of them. EJBCA allows only one of `--query`, `--username`, `--subjectdn`, `--subjectaltname` and `--serialnumber` in a search. When a page is full, the output says which `--page` to ask for next.

`revocationstatus` and `keyrecover` choose the certificate with `--issuer` and `--serialnumber`, or with `--certificate` and a PEM file. `search`, `expiring`, `revocationstatus`, `profile`, `import` and `keyimport` print readable output; add `--json` for EJBCA's raw response. `import` and `keyimport` handle one certificate or keystore per run, and exit with a non-zero code if EJBCA could not import it.

### Approvals

The `approval` commands cover the v1 approval REST resource. They print readable output; add `--json` for EJBCA's raw response.

| Command | What it does |
|---|---|
| `approval search` | Find approval requests by status (`--waiting`, `--processed`, `--expired`), creation date (`--createdafter`, `--createdbefore`, as `yyyy-mm-dd`), expiry (`--expiresin <days>`), `--subjectdn` or `--email` |
| `approval get` | Show a request (`--requestid`), the approvals given so far and the next step |
| `approval status` | Print the status of a request: `PENDING`, `APPROVED`, `REJECTED`, `EXPIRED`, `EXPIRED_AND_NOTIFIED`, `EXECUTED`, `EXECUTION_FAILED` or `EXECUTION_DENIED` |
| `approval process` | Approve (`--approve`) or reject (`--reject`) a request, with an optional `--comment` |

`search` only finds requests the administrator is allowed to see. It requires at least one of `--waiting`, `--processed`, `--expired` or `--expiresin`, since EJBCA finds nothing without one: the dates, `--subjectdn` (which matches part of the DN) and `--email` (a whole address) only narrow those requests down. With `--expiresin`, EJBCA ignores `--processed` and `--expired` and only finds requests waiting for the administrator's approval. EJBCA requires `--createdafter` to be an earlier day than `--createdbefore`. Pages start at 0, and when there may be more results the output says which `--page` to ask for next.

`status` exits with code 0 whatever the status is; scripts read it from the output or from `--json`. `get` and `status` answer with EJBCA's 404 both when the request does not exist and when the administrator is not allowed to see it.

`process` approves or rejects the next partition of the current approval step. For approval profiles whose partitions ask for properties, give them with `--partitionsfile`, a JSON file such as `[{"partition_identifier": 123, "property_list": [{"label": "...", "value": "..."}]}]`; `approval get` shows the partition identifiers and the properties they ask for. EJBCA does not let an administrator approve a request they created, edited or already partly approved. If EJBCA answers 500, the approval may have been stored even though carrying out the approved action failed; check with `approval status`. With a `--partitionsfile` that lists several partitions, EJBCA handles them one at a time, so if one fails, the ones before it may already have been approved or rejected; check with `approval get` before trying again.

For example, when an enrollment needs approval, `certificate enroll`, `request` and `enrollkeystore` print the approval request ID and exit with a non-zero code. A second administrator approves it:

```
java -jar build/erce-2.10.1.jar approval process --requestid 1234 --approve --comment "Checked" --authkeystore /path/to/approver.p12 --authkeystorepass **** --truststore /path/to/ManagementCA.pem --hostname ejbca.example.com:8443
```

When the status is `APPROVED` or `EXECUTED`, the requester gets the certificate. `certificate finalize` also finishes an approved key recovery:

```
java -jar build/erce-2.10.1.jar certificate finalize --requestid 1234 --responseformat DER -p --destination ./certs --authkeystore /path/to/admin.p12 --authkeystorepass **** --truststore /path/to/ManagementCA.pem --hostname ejbca.example.com:8443
```

### End entities

The `endentity` commands cover the v1 and v2 end entity REST resources, which only EJBCA Enterprise has. On Community Edition every command fails with a 404. Run `java -jar build/erce-2.10.1.jar endentity <command> --help` for all options of a command.

| Command | What it does |
|---|---|
| `endentity add` | Add an end entity with status `NEW`: `--username`, `--subjectdn`, `--ca`, `--certificateprofile`, `--endentityprofile` and `--token` are required |
| `endentity edit` | Replace the data of an end entity, with the same options as `add` plus a required `--status` |
| `endentity setstatus` | Set the `--status` and `--token` of an end entity, and optionally a new password |
| `endentity revoke` | Revoke all certificates of an end entity with a `--reason`, and with `--delete` also delete it |
| `endentity delete` | Delete an end entity; its certificates are kept, and are not revoked |
| `endentity search` | Find end entities by `--query`, `--username` or `--subjectdn`, `--ca`, the profiles, `--status` and modification date |
| `endentity profiles` | List the end entity profiles the administrator may create end entities with |
| `endentity profile` | Show the CAs, certificate profiles and subject fields an end entity profile (`--name`) allows |

**`edit` replaces the end entity.** EJBCA does not merge the change with the stored end entity: every option that is left out is cleared or reset, including the subject alternative name, e-mail, key recovery, notifications, validity times and extension and custom data. Pass every field the end entity should keep. The stored password is kept if `--password` is left out, by both `edit` and `setstatus`. Without a status, EJBCA would also set the end entity back to `NEW`, which lets it enroll again, so `edit` requires `--status`; give the current status to keep it.

The token type is one of `USERGENERATED`, `P12`, `BCFKS`, `JKS` or `PEM`. The password is optional for `add`, `edit` and `setstatus`; give it with `--password` (or `file:<path>`), or `-p` to be prompted. `--starttime` and `--endtime` take `yyyy-MM-dd HH:mm:ss`, with a space and no time zone. Extension and custom data are given as JSON files with `--extensiondatafile` and `--customdatafile`, such as `[{"name": "1.2.3.4", "value": "3003020105"}]`.

`revoke` and `delete` act at once, without asking for confirmation. `delete` also reports success for an end entity that does not exist, and revoking an end entity that is already revoked also succeeds. `edit` answers 304 ("did not change the end entity") both when the edit did not go through and when the end entity does not exist.

`search` requires at least one search option and allows only one of `--query`, `--username` and `--subjectdn`. `--match` sets how they are compared, so it needs one of them: `LIKE` (the default), `EQUAL` or `EQUAL_CASE_SENSITIVE` (not for `--query`). Pages start at 1, and when there are more results the output says which `--page` to ask for next. Sorting by CA or profile sorts by database ID, not by name, and a page can then hold more than `--pagesize` end entities.

If `add`, `edit`, `setstatus` or `revoke` needs approval, the command prints the approval request ID and exits with a non-zero code. Once the request is approved (see Approvals), EJBCA makes the change itself; check with `approval status`.

For example, to add an end entity and enroll it:

```
java -jar build/erce-2.10.1.jar endentity add --username server01 --subjectdn "CN=server01.example.com,O=Example,C=SE" --subjectaltname "dNSName=server01.example.com" --ca ServerCA --certificateprofile SERVER --endentityprofile ServerEEP --token USERGENERATED -p --authkeystore /path/to/admin.p12 --authkeystorepass **** --truststore /path/to/ManagementCA.pem --hostname ejbca.example.com:8443
```

```
java -jar build/erce-2.10.1.jar certificate request --requestfile ./server01.csr --username server01 -p --ca ServerCA --destination ./certs --authkeystore /path/to/admin.p12 --authkeystorepass **** --truststore /path/to/ManagementCA.pem --hostname ejbca.example.com:8443
```

To let it enroll again later:

```
java -jar build/erce-2.10.1.jar endentity setstatus --username server01 --status NEW --token USERGENERATED -p --authkeystore /path/to/admin.p12 --authkeystorepass **** --truststore /path/to/ManagementCA.pem --hostname ejbca.example.com:8443
```

### Crypto tokens

The `cryptotoken` commands cover the v1 crypto token REST resource, which only EJBCA Enterprise has. On Community Edition every command fails with a 404. Each command takes the crypto token's `--name`. Run `java -jar build/erce-2.10.1.jar cryptotoken <command> --help` for all options of a command.

| Command | What it does |
|---|---|
| `cryptotoken activate` | Activate a crypto token with its activation code: `--activationcode` (or `file:<path>`), or `-p` to be prompted |
| `cryptotoken deactivate` | Deactivate a crypto token |
| `cryptotoken generatekeys` | Generate a key pair with `--alias` and `--keyspec`, and optionally `--keyalg` and `--keyusage` (`SIGN`, `ENCRYPT` or `SIGN_ENCRYPT`) |
| `cryptotoken removekeys` | Remove the key pair with `--alias` |

The key specification is the key size, curve or algorithm name: `--keyalg RSA --keyspec 4096`, `--keyspec secp256r1`, `--keyspec Ed25519` or `--keyspec ML-DSA-65`. For a composite key, give the whole composite algorithm in `--keyspec` and an alias that ends in `-COMPOSITE`.

EJBCA answers 422 for an unknown crypto token, a wrong activation code, an alias that is in use (`generatekeys`) or not in use (`removekeys`, also for a soft crypto token that is not active), and 503 if the crypto token's device is unavailable. `deactivate` prints EJBCA's message: a crypto token with auto-activation is reactivated at once, and the command still succeeds, so don't assume the crypto token is inactive afterwards. `removekeys` acts at once, without asking for confirmation, and a CA that uses the key stops working.

For example, to generate a key pair:

```
java -jar build/erce-2.10.1.jar cryptotoken generatekeys --name "Signing Token" --alias signKey --keyalg RSA --keyspec 4096 --authkeystore /path/to/admin.p12 --authkeystorepass **** --truststore /path/to/ManagementCA.pem --hostname ejbca.example.com:8443
```

### Configuration (ConfigDump)

The `configdump` commands cover the v1 configdump REST resource, which only EJBCA Enterprise has. On Community Edition every command fails with a 404. Run `java -jar build/erce-2.10.1.jar configdump <command> --help` for all options of a command.

`configdump export` writes the configuration to `--out` (default: the present working directory), one directory per type and one file per item. The files hold JSON under a `.yaml` name. An item whose name can not be a file name, or two names that differ only in case, fail the export before anything is written; use `--zip` for those. Exporting into a directory that holds an earlier export leaves files of items that are no longer there, with a warning: remove them, or `import` brings them back. `configdump import --in` reads such a directory back, skipping directories whose names start with a dot; it does not read the YAML files of EJBCA's own ConfigDump tool. For those, use a zip file: `export --zip <file>` writes a zip file of YAML files (readable only by its owner), and `import --zip <file>` imports one.

To export part of the configuration, give `export` a `--type`, by name (`CA`, `CERTPROFILE`) or directory (`certification-authorities`), in any case, and optionally a `--setting` with the name of one item. The setting is matched case-insensitively and `*` is a wildcard. An unknown type or setting gives a 404. `--include`, `--exclude` and `--exportCasForPeerImport` only work for the whole configuration and `--zip`.

`import` takes `--overwrite` (`abort`, `skip` or `yes`) and `--resolve` (`abort`, `skip` or `useDefault`), in any case; both default to `abort`. EJBCA first checks the import without saving anything, so with the defaults an existing item or a missing reference fails the import before anything changes. EJBCA's errors and warnings are printed.

Changed in 2.7.0: `export` and `import` exit with a non-zero code when EJBCA reports an error. Before, they exited with 0, and `import` reported an import that EJBCA answered with `"success": false` as successful, so an earlier import reported that way may not have gone through. `--include` and `--exclude` values are now encoded, so a name with a space works, and `export` no longer prints the whole export to standard error; add `--json` to print EJBCA's response instead of writing files.

For example, to export the certificate profiles and import them on another instance:

```
java -jar build/erce-2.10.1.jar configdump export --type CERTPROFILE --out ./dump --authkeystore /path/to/admin.p12 --authkeystorepass **** --truststore /path/to/ManagementCA.pem --hostname ejbca.example.com:8443
```

```
java -jar build/erce-2.10.1.jar configdump import --in ./dump --overwrite skip --authkeystore /path/to/admin.p12 --authkeystorepass **** --truststore /path/to/ManagementCA.pem --hostname ejbca2.example.com:8443
```

### SSH

The `ssh` commands cover the v1 SSH REST resource, which only EJBCA Enterprise with the SSH module has. On Community Edition every command fails with a 404, and an EJBCA without the SSH module answers 422. Run `java -jar build/erce-2.10.1.jar ssh <command> --help` for all options of a command.

| Command | What it does |
|---|---|
| `ssh pubkey` | Print the public key of the SSH CA `--ca` in OpenSSH format, for `TrustedUserCAKeys` in `sshd_config` or an `@cert-authority` line in `known_hosts` |
| `ssh enroll` | Enroll for an SSH certificate for the OpenSSH public key in `--pubkey`, and print the certificate line |

`ssh enroll` takes `--keyid`, `--username`, the enrollment password (`--password`, `file:<path>`, or `-p` to be prompted) and `--endentityprofile`. EJBCA creates the end entity, or updates it with the given password if the username exists, and issues the certificate in the same call. `--certificateprofile` and `--ca` default to the end entity profile's defaults. Optional: `--principals` (comma-separated; the end entity profile needs an SSH principal field for each), `--comment`, the critical options `--forcecommand` and `--sourceaddress`, and `--notbefore` and `--notafter` as ISO 8601 dates, such as `2026-06-15T14:07:09Z`. The certificate profile decides whether the dates are used, and the validity never goes past the CA's.

The public key must be in the one-line OpenSSH format that `ssh-keygen` writes. An RFC 4716 file (`---- BEGIN SSH2 PUBLIC KEY ----`) is rejected, since EJBCA does not read it; convert it with `ssh-keygen -i -f <file>`.

Both commands write the line to `--out` instead of printing it, if given. `ssh` and `ssh-keygen` look for a certificate next to its key as `<key>-cert.pub`, so for `id_ed25519.pub` write it to `id_ed25519-cert.pub`. Check it with `ssh-keygen -L -f id_ed25519-cert.pub`. Add `--json` to print EJBCA's response instead.

CA names are case sensitive: `ssh pubkey` gives a 404 for an unknown CA, and a 500 for a CA that is not an SSH CA. For `ssh enroll`, EJBCA only finds profiles and CAs you are authorized to. A wrong name gives a 400, and so does a certificate profile that is not available in the end entity profile, or more principals than it has fields for. A public key EJBCA can not read gives a 500.

For example, to enroll for a user certificate:

```
java -jar build/erce-2.10.1.jar ssh enroll --pubkey ~/.ssh/id_ed25519.pub --keyid alice-laptop --principals alice --username alice -p --endentityprofile "SSH Users" --certificateprofile "SSH User" --ca "SSH CA" --out ~/.ssh/id_ed25519-cert.pub --authkeystore /path/to/admin.p12 --authkeystorepass **** --truststore /path/to/ManagementCA.pem --hostname ejbca.example.com:8443
```

### ACME

`acme deleteaccounts` covers the v1 ACME REST resource, which only EJBCA Enterprise has. On Community Edition it fails with a 404. It deletes ACME accounts, with their orders, authorizations and challenges, chosen by `--accountids` (comma-separated), `--notusedsince` (an ISO 8601 date, not in the future), or both. The given IDs come first, then the unused accounts, up to `--max` in all (1 to 1000, default 1000); more IDs than `--max` are rejected.

Accounts are deleted at once, without confirmation, and can not be restored, so run it with `--dryrun` first, which lists the accounts that would be deleted. A dry run lists the IDs given with `--accountids` without checking that they exist. After a deletion, the command lists the deleted accounts, and any IDs EJBCA did not find as "Not found"; these still give exit code 0. Add `--json` to print EJBCA's response instead.

EJBCA's query for `--notusedsince` fails on some databases, such as MariaDB, with a 500. Use `--accountids` there.

For example, to see which accounts not used since the start of 2026 would be deleted:

```
java -jar build/erce-2.10.1.jar acme deleteaccounts --notusedsince 2026-01-01T00:00:00Z --dryrun --authkeystore /path/to/admin.p12 --authkeystorepass **** --truststore /path/to/ManagementCA.pem --hostname ejbca.example.com:8443
```

### Additional Commands

#### How the Stress Tests Measure

This applies to both `stress` and `ocspstress`.

> **Changed in 2.9.0:** results are not comparable with those of earlier versions, because earlier versions measured the client as much as the server.
> - `--threads N` now runs N requests at the same time. Before, at most one fewer than the number of processors of the client machine ran at once, whatever `--threads` said.
> - Connections are now reused, so throughput is higher with the same options. Use `--newconnection` to get the earlier behavior.
> - Latency now covers only the HTTP exchange of successful requests, with microsecond precision. `stress` reports latency percentiles instead of "Average issuance time", which was the inverse of the throughput rather than a latency.
> - Failures are summarized by kind instead of being listed one by one.
> - `ocspstress` hashes the CertID with SHA-256 instead of SHA-1. Use `--certidhash SHA1` for a responder that only accepts SHA-1.
> - `ocspstress` checks the responder certificate: a response must be signed by the `--cacertfile` CA, or by a certificate that the CA issued for OCSP signing (extended key usage OCSPSigning) and that is valid now. Other responses count as `Untrusted responder certificate` failures. Before, any certificate in the response was accepted.
> - `ocspstress` signs requests with an algorithm that suits the `--ocspauthstore` key, such as SHA384withECDSA for a P-384 key or ML-DSA-65, instead of always SHA256withRSA. RSA keys still use SHA256withRSA.

- **Threads:** each of the `--threads` threads sends one request at a time, so N threads keep N requests in flight.
- **Connections:** each thread keeps its connection, and for HTTPS its TLS session, open across requests, as most real clients do. The results then measure how EJBCA handles requests rather than TCP and TLS setup. To load test connection setup and TLS client authentication instead, add `--newconnection`: every request then opens a new connection, with a new TLS handshake for HTTPS.
- **Timeout:** a request fails if connecting or waiting for response data takes longer than `--timeout` seconds (default 60), so a hung connection can't silently take a thread out of the test.
- **Latency:** measured from sending the request until the whole response has been read, for successful requests only, and reported in milliseconds as min, mean, P50, P95, P99 and max. Building and signing the request and checking the response are not included. Memory use doesn't grow with the number of requests, so `ocspstress` can run without `--duration`. `stress` reports issuance latency, and revocation latency with `--revoke` or `--revokefile`.
- **Failures:** counted by kind: the HTTP status code, or the error for a request that got no response, such as `Request error: SocketTimeoutException`. While the test runs, each kind is logged at most once every 5 seconds, so a failing server doesn't flood the console and slow the test down. At the end, the summary lists the count for each kind and the first 100 failure messages.
- **Warm-up:** `--warmup <seconds>` sends requests from the start but counts only those that complete after the warm-up, so JIT compilation, connection setup and caches warming up on both sides don't affect the results. The report says how many requests were not counted. For `ocspstress`, `--duration` starts after the warm-up. For `stress`, the warm-up requests are taken from the `--threads` × `--certs` total and left out of the totals in the results, and with `--revoke` a revocation is counted only if its issuance was. The warm-up requests are real: certificates issued or revoked during the warm-up stay so, and are listed by `--savecerts`.
- **Ctrl+C:** stopping `ocspstress` reports everything measured until then, and writes `--outputfile` if one was given.
- **CSV output:** `stress` appends latency columns (min, mean, P50, P95, P99 and max in ms) after the `Timestamp` column. `ocspstress` keeps its columns, and its response times now have three decimals.

`stress` generates every CSR before the test starts, on one thread per processor, and keeps them all in memory, so the JVM needs heap in proportion to the total number of certificates (threads × certs × (1 + history)). Per million certificates, plan for at least:

| Key algorithm | Heap per million certificates |
|---|---|
| ECDSA P-256 | 1 GB |
| RSA 2048 | 1.5 GB |
| ML-DSA-44 | 6 GB |
| ML-DSA-65 | 8 GB |
| ML-DSA-87 | 11 GB |

With `--savecerts`, add a few hundred bytes per certificate for the serial number and issuer DN that are kept until the file is written.

By default the JVM uses at most a quarter of the machine's memory. Set more with `-Xmx`, for example `java -Xmx16g -jar build/erce-2.10.1.jar stress ...`.

#### X509 Stress Test

The X509 stress test command performs multi-threaded certificate issuance testing against EJBCA to measure performance and throughput.

**Basic Usage:**
```bash
java -jar build/erce-2.10.1.jar stress \
  --authkeystore /path/to/admin.p12 \
  --authkeystorepass password \
  --truststore /path/to/ManagementCA.pem \
  --hostname ejbca.example.com:8443 \
  --ca "MyCA" \
  --certificateprofile "ENDUSER" \
  --endentityprofile "MyProfile" \
  --threads 10 \
  --certs 100
```

**Advanced Features:**

*Custom Subject DN and SAN:*
```bash
java -jar build/erce-2.10.1.jar stress \
  --authkeystore /path/to/admin.p12 \
  --authkeystorepass password \
  --truststore /path/to/ManagementCA.pem \
  --hostname ejbca.example.com:8443 \
  --ca "MyCA" \
  --certificateprofile "ENDUSER" \
  --endentityprofile "MyProfile" \
  --threads 5 \
  --certs 50 \
  --subjectdn "CN=User,OU=Engineering,O=Keyfactor,C=US" \
  --san "dnsName=user.example.com,ipAddress=10.0.0.1"
```

*Certificate History Testing (multiple certs per entity):*
```bash
java -jar build/erce-2.10.1.jar stress \
  --authkeystore /path/to/admin.p12 \
  --authkeystorepass password \
  --truststore /path/to/ManagementCA.pem \
  --hostname ejbca.example.com:8443 \
  --ca "MyCA" \
  --certificateprofile "ENDUSER" \
  --endentityprofile "MyProfile" \
  --threads 10 \
  --certs 100 \
  --history 2
```

*Revocation Testing:*
```bash
java -jar build/erce-2.10.1.jar stress \
  --authkeystore /path/to/admin.p12 \
  --authkeystorepass password \
  --truststore /path/to/ManagementCA.pem \
  --hostname ejbca.example.com:8443 \
  --ca "MyCA" \
  --certificateprofile "ENDUSER" \
  --endentityprofile "MyProfile" \
  --threads 10 \
  --certs 100 \
  --revoke \
  --savecerts issued_certs.txt
```

*Bulk Revocation from File:*
```bash
java -jar build/erce-2.10.1.jar stress \
  --authkeystore /path/to/admin.p12 \
  --authkeystorepass password \
  --truststore /path/to/ManagementCA.pem \
  --hostname ejbca.example.com:8443 \
  --revokefile issued_certs.txt \
  --threads 10
```

*Progress Tracking and CSV Output:*
```bash
java -jar build/erce-2.10.1.jar stress \
  --authkeystore /path/to/admin.p12 \
  --authkeystorepass password \
  --truststore /path/to/ManagementCA.pem \
  --hostname ejbca.example.com:8443 \
  --ca "MyCA" \
  --certificateprofile "ENDUSER" \
  --endentityprofile "MyProfile" \
  --threads 10 \
  --certs 100 \
  --progressinterval 5 \
  --outputformat csv \
  --outputfile results.csv
```

#### OCSP Stress Test

The OCSP stress test command performs multi-threaded OCSP status lookups to test OCSP responder performance.

**Basic Usage:**
```bash
java -jar build/erce-2.10.1.jar ocspstress \
  --ocspurl "http://ejbca.example.com:8080/ejbca/publicweb/status/ocsp" \
  --ocspsnfile serial_numbers.txt \
  --cacertfile ca.pem \
  --threads 10 \
  --waittime 50
```

**Serial Number File Formats:**

Simple format (one serial per line):
```
12345678
0xABCDEF123456
987654321
```

Or use the pipe-delimited format from `--savecerts`:
```
1A2B3C4D5E6F|CN=Test CA,O=Keyfactor,C=US
7G8H9I0J1K2L|CN=Test CA,O=Keyfactor,C=US
```

**Advanced Features:**

*Time-Limited Test with Random Wait:*
```bash
java -jar build/erce-2.10.1.jar ocspstress \
  --ocspurl "http://ejbca.example.com:8080/ocsp" \
  --ocspsnfile serial_numbers.txt \
  --cacertfile ca.pem \
  --threads 20 \
  --waittime 100 \
  --duration 300 \
  --randomwait
```

*CertID Hash Algorithm:*

The issuer name and key hashes in each request's CertID use SHA-256 by default. Choose another algorithm with `--certidhash`: `SHA1`, `SHA224`, `SHA256`, `SHA384`, `SHA512`, `SHA512-224`, `SHA512-256`, `SHA3-224`, `SHA3-256`, `SHA3-384` or `SHA3-512`. The responder must accept it. EJBCA answers `malformedRequest` and logs "Invalid algorithm used for hashing CertID" for algorithms it doesn't accept.
```bash
java -jar build/erce-2.10.1.jar ocspstress \
  --ocspurl "http://ejbca.example.com:8080/ocsp" \
  --ocspsnfile serial_numbers.txt \
  --cacertfile ca.pem \
  --threads 5 \
  --waittime 100 \
  --certidhash SHA384
```

*Maximum Load from One Client:*

`ocspstress` prepares what is the same for every request before the test starts, so each request costs the client little CPU. To push one client further:
- `--ocspnoncelen 0` sends requests without a nonce. Unsigned requests without a nonce are then the same every time for a serial number, so each is built once, the first time its serial number is picked, and then reused. Responders may answer them from a cache, which tests the cache rather than response signing.
- `--noverify` skips checking the response signature and the responder certificate. Responses from the wrong responder then count as successful, so check the setup with a short verified run first.
```bash
java -jar build/erce-2.10.1.jar ocspstress \
  --ocspurl "http://ejbca.example.com:8080/ocsp" \
  --ocspsnfile serial_numbers.txt \
  --cacertfile ca.pem \
  --threads 50 \
  --waittime 0 \
  --duration 60 \
  --ocspnoncelen 0 \
  --noverify
```

*GET Requests (instead of POST):*
```bash
java -jar build/erce-2.10.1.jar ocspstress \
  --ocspurl "http://ejbca.example.com:8080/ocsp" \
  --ocspsnfile serial_numbers.txt \
  --cacertfile ca.pem \
  --threads 5 \
  --waittime 100 \
  --reqtype GET
```

*Save Debug Requests and Responses:*
```bash
java -jar build/erce-2.10.1.jar ocspstress \
  --ocspurl "http://ejbca.example.com:8080/ocsp" \
  --ocspsnfile serial_numbers.txt \
  --cacertfile ca.pem \
  --threads 5 \
  --waittime 100 \
  --saveocsp /tmp/ocsp-debug
```

*Progress Tracking and Markdown Output:*
```bash
java -jar build/erce-2.10.1.jar ocspstress \
  --ocspurl "http://ejbca.example.com:8080/ocsp" \
  --ocspsnfile serial_numbers.txt \
  --cacertfile ca.pem \
  --threads 10 \
  --waittime 50 \
  --duration 60 \
  --progressinterval 5 \
  --outputformat markdown \
  --outputfile results.md
```

**Integrated Workflow (X509 + OCSP):**
```bash
# Step 1: Issue certificates and save for OCSP testing
java -jar build/erce-2.10.1.jar stress \
  --authkeystore /path/to/admin.p12 \
  --authkeystorepass password \
  --truststore /path/to/ManagementCA.pem \
  --hostname ejbca.example.com:8443 \
  --ca "MyCA" \
  --certificateprofile "ENDUSER" \
  --endentityprofile "MyProfile" \
  --threads 10 \
  --certs 100 \
  --savecerts issued_certs.txt

# Step 2: Run OCSP stress test on issued certificates
java -jar build/erce-2.10.1.jar ocspstress \
  --ocspurl "http://ejbca.example.com:8080/ocsp" \
  --ocspsnfile issued_certs.txt \
  --cacertfile myca.pem \
  --threads 10 \
  --waittime 50
```

## Post-Quantum Cryptography Support

Erce can enroll and stress test with post-quantum key algorithms. Whether EJBCA issues the certificate depends on the EJBCA version and on the key algorithms the certificate profile allows. The table lists what Erce itself supports.

| Command | Post-quantum algorithms | How |
|---|---|---|
| `enroll genkeys` | ML-DSA-44, ML-DSA-65, ML-DSA-87 and the twelve SLH-DSA (FIPS 205) parameter sets, SLH-DSA-SHA2-128S to SLH-DSA-SHAKE-256F | Erce generates the key pair locally, signs the CSR with the matching algorithm and writes `<username>.p12` |
| `enroll withkeys` | ML-DSA and SLH-DSA | Erce signs the CSR with your own key pair. The private key must be an unencrypted PKCS#8 PEM (`-----BEGIN PRIVATE KEY-----`) |
| `stress` | ML-DSA-44, ML-DSA-65, ML-DSA-87 | Use `--keyalg`. `--savekeys` and `--loadkeys` name ML-DSA keys `key_<algorithm>_<threadId>_<keyIndex>.pem`, for example `key_ml-dsa-44_0_0.pem` |
| `certificate enrollcompositekem` | Composite ML-KEM, for example MLKEM768-ECDH-P256-SHA3-256 | Enrolls from a separate ML-KEM public key and a separate RSA, ECDH, X25519 or X448 public key |
| `certificate request --requesttype PUBLICKEY` | ML-DSA-44, ML-DSA-65, ML-DSA-87; the twelve SLH-DSA parameter sets, SLH-DSA-SHA2-128S to SLH-DSA-SHAKE-256F; ML-KEM-512, ML-KEM-768, ML-KEM-1024; FALCON-512, FALCON-1024; LMS; composite ML-DSA: MLDSA44-RSA2048-PSS-SHA256, MLDSA44-Ed25519-SHA512, MLDSA44-ECDSA-P256-SHA256, MLDSA65-RSA3072-PSS-SHA512, MLDSA65-RSA4096-PSS-SHA512, MLDSA65-ECDSA-P256-SHA512, MLDSA65-ECDSA-P384-SHA512, MLDSA65-ECDSA-brainpoolP256r1-SHA512, MLDSA65-Ed25519-SHA512, MLDSA87-RSA3072-PSS-SHA512, MLDSA87-RSA4096-PSS-SHA512, MLDSA87-ECDSA-P384-SHA512, MLDSA87-ECDSA-P521-SHA512, MLDSA87-ECDSA-brainpoolP384r1-SHA512, MLDSA87-Ed448-SHAKE256; composite ML-KEM: MLKEM768-RSA2048-SHA3-256, MLKEM768-RSA3072-SHA3-256, MLKEM768-RSA4096-SHA3-256, MLKEM768-X25519-SHA3-256, MLKEM768-ECDH-P256-SHA3-256, MLKEM768-ECDH-P384-SHA3-256, MLKEM768-ECDH-brainpoolP256r1-SHA3-256, MLKEM1024-RSA3072-SHA3-256, MLKEM1024-ECDH-P384-SHA3-256, MLKEM1024-ECDH-brainpoolP384r1-SHA3-256, MLKEM1024-X448-SHA3-256, MLKEM1024-ECDH-P521-SHA3-256 | These are the post-quantum key algorithms a certificate profile can allow. Erce sends the public key file to EJBCA unchanged. No proof of possession is needed, so this also works for KEM keys, which cannot sign a CSR |

Leave out `--keyspec` for ML-DSA and SLH-DSA: the algorithm name sets the parameters. Key algorithm names are not case sensitive in `enroll genkeys`.

To enroll for an ML-DSA certificate with a key generated by Erce:

```
java -jar build/erce-2.10.1.jar enroll genkeys --keyalg ML-DSA-65 --username pqc01.example.com -p --subjectdn "CN=pqc01.example.com" --ca MyCA --certificateprofile "ENDUSER" --endentityprofile "MyProfile" --destination ./certs --authkeystore /path/to/admin.p12 --authkeystorepass **** --truststore /path/to/ManagementCA.pem --hostname ejbca.example.com:8443
```

To enroll for a composite ML-KEM certificate from separate component keys, the certificate profile must allow separate composite ML-KEM component keys (`certificate profile` shows this) and the end entity must already exist:

```
java -jar build/erce-2.10.1.jar certificate enrollcompositekem --keyalg MLKEM768-ECDH-P256-SHA3-256 --mlkempublickey mlkem768-pub.pem --traditionalpublickey p256-pub.pem --username kem01 -p --ca MyCA --destination ./certs --authkeystore /path/to/admin.p12 --authkeystorepass **** --truststore /path/to/ManagementCA.pem --hostname ejbca.example.com:8443
```

Enrolling from separate component keys does not conform to section 9.3 of draft-ietf-lamps-pq-composite-kem. Use `certificate request --requesttype PUBLICKEY` with a composite ML-KEM public key where that matters.

Not supported: Erce does not generate FALCON, LMS, ML-KEM or composite ML-DSA keys. `certificate enrollkeystore` passes `--keyalg` and `--keyspec` to EJBCA unchanged, so the algorithms it can use are the ones EJBCA can generate.

## Community Support
In the [Keyfactor Community](https://www.keyfactor.com/community/), we welcome contributions. 

The Community software is open-source and community-supported, meaning that **no SLA** is applicable.

* To report a problem or suggest a new feature, go to [Issues](../../issues).
* If you want to contribute actual bug fixes or proposed enhancements, see the [Contributing Guidelines](CONTRIBUTING.md) and go to [Pull requests](../../pulls).

## Commercial Support

Commercial support is available for [EJBCA Enterprise](https://www.keyfactor.com/products/ejbca-enterprise/).

## License
For license information, see [LICENSE](LICENSE). 

## Related Projects
### On GitHub
See all [Keyfactor EJBCA GitHub projects](https://github.com/orgs/Keyfactor/repositories?q=ejbca). 

### On DockerHub
See the [EJBCA container on DockerHub](https://hub.docker.com/r/keyfactor/ejbca-ce).
