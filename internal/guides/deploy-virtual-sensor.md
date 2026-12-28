# Deploy a virtual sensor on VMware

A Corelight virtual sensor is an OVF template (an image) in a vCenter content library. `fm_vsensor_deploy` creates the VM from it, sets its vApp properties (address, Fleet Manager, community string, license), powers it on and waits for it to join Fleet Manager. The sensor opens the connection to Fleet Manager itself, on TCP 1443; Fleet Manager never connects to it.

## Before

1. **Image.** Call `fm_vsensor_images` and ask the user which image to deploy, listing the ones found. For a first deploy there is often none: the user copies the vSphere image link from Corelight Cloud and stores it at a hidden prompt, then `fm_vsensor_image_import` adds it (follow that tool's preview). If the content library does not exist, recommend creating one (the import can create it). Corelight Cloud may have a newer image than the library.
2. **License.** Ask whether to use the Customer ID or a seedling key; most customers use the Customer ID. Never take either in the chat:
   - Customer ID: the user runs `fleet-mcp secret set corelight-customer-id`. The sensor downloads its license from Corelight after it joins, so it needs to reach Corelight.
   - Seedling key (offline): the user runs `fleet-mcp secret import seedling-key.txt <path>`.
3. **Fleet Manager.** Ask which Fleet Manager the sensor joins. Its community string must be stored for that host (`fm_secrets_status` with the host); `fleet_server` defaults to the host in the Fleet Manager's URL, so set it when sensors reach Fleet Manager by another name or address.
4. **Versions.** Virtual sensor images are not built for every release: on first boot a sensor upgrades itself when a newer release is available, which can take a few hours. In production Fleet Manager should be at or above the sensor version, including the release the sensor will upgrade to; a newer sensor still works, but its new features may not be supported in Fleet Manager. The preview warns; it never blocks on this. If the user wants to, upgrade Fleet Manager first (fm_guide topic maintain-fleet-manager).
5. **Placement.** Ask for the VM name, ESXi host, datastore, the management port group and the monitoring port group (a port group that receives the mirrored or tapped traffic, with promiscuous mode allowed), and either a static address (ip with prefix, gateway, DNS servers, optional search domain) or DHCP. CPU and memory default to the image's; size them for the traffic.

## Preview and deploy

6. Call `fm_vsensor_deploy` without confirm_token. Show the user the image and version, the VM name, host, datastore and free space, the network mapping, the address, the Fleet Manager and the license method, plus every warning and blocker. Secret values show as `[secret]`.
7. After the user approves, call again with confirm_token. The call deploys, sizes and powers on the VM, then waits up to `wait_minutes` (default 20) for the sensor to join Fleet Manager. It usually joins a few minutes after power-on and first shows as `sensor_<address>`.
8. If it has not joined yet, follow it with `status: true` and the same name (and ip) every few minutes.

## When it hangs

9. Check, in this order:
   - **License (Customer ID):** if no license is available in the customer's Corelight account, the deploy stalls without an immediate error. The VM console in vCenter shows it; once joined, the status shows `sensor_license.active` false. The user checks their licenses with Corelight.
   - **Reachability:** the management address, gateway and DNS, and that the sensor can reach Fleet Manager on TCP 1443.
   - **Community string:** it must match Fleet Manager's `messaging.community-string`.
   - **Storage:** a slow or full datastore slows first boot a lot.
10. A disconnect soon after it joins is usually the first-boot upgrade: the sensor goes offline while it upgrades and comes back on the new release, which can take a few hours.

## After

11. Put the sensor in a group with a policy (`fm_group_manage`, fm_guide topic change-sensor-policy), rename it from `sensor_<address>`, push content (fm_guide topic push-content), and check it with `fm_sensor_diagnose` once any upgrade has finished.
12. The vApp properties keep the community string and the Customer ID or seedling key, readable by any vCenter user who can see the VM's settings. Once the sensor has joined and `status` shows its own license (not the built-in default), offer `fm_vsensor_deploy` with `clear_secrets: true`: it shuts a running sensor down from the guest, empties those properties and powers it on again, which stops capture for about 10 minutes, so ask when that suits the user. A sensor reads its vApp properties on first boot only, so it keeps working.
13. DNS records for the sensor are the user's to add.
