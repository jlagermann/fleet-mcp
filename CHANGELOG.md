# Changelog

All notable changes to fleet-mcp. Versions follow [Semantic Versioning](https://semver.org); until 1.0, a minor version may change tool arguments or results.

## Unreleased

- **fm_vsensor_deploy** `clear_secrets: true` (new): once a sensor has joined Fleet Manager and has its own license, empties the community string, Customer ID and seedling key from its VM's vApp properties, where vCenter users could read them. A running VM is shut down from the guest, cleared and powered on through vCenter; the tool waits for the sensor to reconnect. Each property is removed and added back without a value (vCenter ignores an edit that empties one), and the result is read back. Tested on a 29.2.8 sensor: it reconnected with its license.
- **fm_vsensor_deploy** `status`: a disconnected sensor is reported as disconnected (still booting, or its first-boot upgrade) before its license, which Fleet Manager only shows while it is connected.

## 0.2.0 — 2026-12-17

Virtual sensors on VMware: import a Corelight sensor image into a vCenter content library, deploy a sensor from it, and follow the sensor into Fleet Manager. Three new tools (53 in all), one new guide, four new secrets. Tested against vCenter 6.7 with the 29.2.8 image: two sensors deployed, both joined Fleet Manager and downloaded their licenses with the Customer ID.

- **fm_vsensor_images** (new): lists the Corelight sensor images in vCenter content libraries, newest version first, with each library's datastore and free space. With `image`, it reads the image's OVF descriptor for its vApp properties, networks and hardware. Property names differ between image versions, so they are read from each image. Images are recognised by the description `fm_vsensor_image_import` writes, whatever the item is named, or by a Corelight release name.
- **fm_vsensor_image_import** (new): imports an image into a content library from its Corelight Cloud download link. The user stores the link with `fleet-mcp secret set sensor-image-url`, so it never passes through the chat, and every error has it removed. The preview reads the start of the OVA: version, size, published SHA-256, link expiry, OVF properties and manifest. vCenter downloads the image itself, the imported disks are checked against the manifest, and the link is deleted afterwards. It can create the library.
- **fm_vsensor_deploy** (new): deploys a virtual sensor from a library image and follows it into Fleet Manager.
  - The preview checks the image, the ESXi host, datastore space, both port groups, the folder, and that no VM already has the name or address. It warns when Fleet Manager is older than the image or already lists a sensor at that address.
  - vApp property keys are mapped by role, so 28.x and 29.x images both work.
  - The community string comes from the Fleet Manager host's stored secret, and the license from `corelight-customer-id` or `seedling-key.txt`. Their values show as `[secret]` and are bound to the confirm token.
  - The confirmed call deploys, resizes, powers on and waits for the sensor to join. `status: true` reports the VM, the Fleet Manager record, whether the sensor has its own license (not the built-in default one) and the first-boot upgrade, with what to check when a deploy hangs.
- New guide **deploy-virtual-sensor**.
- **vCenters** are configured in `vsphere.json` (`FLEET_MCP_VSPHERE_FILE`), with each password stored as the host secret `vsphere-password`. An untrusted vCenter certificate is reported with its fingerprint to pin as `cert_sha256`.
- New secrets: `vsphere-password`, `sensor-image-url`, `corelight-customer-id` (set at a hidden prompt) and `seedling-key.txt` (imported from a file).
- Dependencies: new `github.com/vmware/govmomi` v0.56.2 (VMware's Go library for vSphere); `github.com/modelcontextprotocol/go-sdk` 1.8.0 → 1.9.1; `golang.org/x/crypto` 0.59.0 → 0.60.0.

## 0.1.4 — 2026-12-10

Security update; no changes to tools or their behaviour.

- **Go 1.27.5:** fleet-mcp is built with Go 1.27.5, which fixes four standard-library vulnerabilities that govulncheck finds in fleet-mcp's code paths: [GO-2026-7049](https://pkg.go.dev/vuln/GO-2026-7049) (an HTTPS proxy could see HTTP/2 requests in `net/http`), [GO-2026-7051](https://pkg.go.dev/vuln/GO-2026-7051) (excessive CPU in IDNA processing in `net/http`), [GO-2026-7052](https://pkg.go.dev/vuln/GO-2026-7052) (excessive CPU from many trailers in HTTP/2) and [GO-2026-7038](https://pkg.go.dev/vuln/GO-2026-7038) (excessive memory from JSON decoding errors in `encoding/json`).

## 0.1.3 — 2026-12-10

Tested with Fleet Manager 29.2.12. Its REST and GraphQL APIs are identical to 29.2.6's; its settings schema adds the `php2shell_detect` package and an S3 Smart PCAP setting, and no longer gives a default for some Corelight package settings.

- **Policy defaults:** where Fleet Manager's settings schema gives no default for a package setting (19 settings of 7 Corelight packages in 29.2.12, and others in every 29.2 release), fleet-mcp now takes the default from the package's own metadata. Policy update previews, read-back checks and `fm_policy_diff` no longer treat, for example, a traceroute interval of 180 or a setting that is on by default as unset or off.
- **fm_policy_create** recommends the new PHP2Shell Detect package (`php2shell_detect`) for north-south sensors, and accepts any Corelight package the target Fleet Manager offers by setting key, short name, `corelight:<name>` or summary, even one fleet-mcp does not list yet.
- **fm_backups** shows the backup image's file name, size and creation date, which Fleet Manager sends in its own headers. It reports "no backup generation running" instead of an empty status.

## 0.1.2 — 2026-11-30

Security and dependency update; no changes to tools or their behaviour.

- **Go 1.27.4:** release binaries are built with Go 1.27.4, which fixes [GO-2026-6859](https://pkg.go.dev/vuln/GO-2026-6859) (an HTTP/1 server crash caused by a MaxBytesReader header race in `net/http`).
- Dependency updates: `golang.org/x/crypto` 0.59.0 and `golang.org/x/term` 0.48.0.

## 0.1.1 — 2026-11-04

Tested with Fleet Manager 29.2.6, whose REST and GraphQL APIs are identical to 29.2.2's.

- **Suricata tuning files:** after a converted modify.conf is pushed, fleet-mcp reads back every rule the file should change and reports any that Fleet Manager did not change as expected.
- **Suricata tuning files:** the preview warns about control characters in a line (for example a backspace left by a script that wrote `\b` through `printf`); they are invisible in most editors but change what a regex matches.
- **fm_sensor_fleet** refuses Software Sensors with an explanation; it moves appliance sensors only.
- **fm_host_diagnose** no longer reports a synchronized ntpsec clock as unsynchronized. It now uses the leap indicator and stratum, since ntpsec can report `sync_unspec` while in sync.
- **Policy updates** report changed links (Suricata policy, collections, YARA ruleset, bundle) in their summary.
- The `enable_packages` example names a package Fleet Manager 29.2 has.

## 0.1.0 — 2026-11-04

First public release (beta). Tested with Fleet Manager 29.2.2.

- **50 tools and 14 guides**, also offered as MCP prompts. The server is read-only unless writes are enabled. Every change previews first and runs only with a confirm token, which is single-use and valid for 30 minutes. Executed changes are written to an audit log.
- **Install and maintain Fleet Manager** on Ubuntu over SSH: readiness checks, install, configuration and certificates, upgrades with a backup first, and host diagnostics.
- **Several Fleet Managers** from one server, with read-only ones protected.
- **Sensor policies:** create from a profile, change, assign to groups, delete, compare, and copy between Fleet Managers (exporters, tokens, Suricata policies, collections, YARA and bundles included).
- **Content:** push intel, input, YARA, Suricata rules and configuration, tuning files and Zeek package bundles. Includes Suricata rule modifiers and a real `suricata -T` test. Corelight-update syntax in tuning files can be converted.
- **Collections and YARA rulesets:** create, change, link and unlink.
- **Sensors:** health and diagnostics, read-only checks over SSH, reboot and update actions, Corelight Support remote access, and moving a sensor between Fleet Managers.
- **Software Sensor upgrades** on Ubuntu.
- **Fleet Manager users:** list, create, change roles and 2FA, and delete.
- **Fleet-wide health** and policy drift views.
- Release binaries for Linux, Windows and macOS with SHA-256 checksums and build provenance attestations.
