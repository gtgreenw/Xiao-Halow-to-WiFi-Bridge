# XIAO ESP32-C6 OpenMANET mesh point

Experimental ESP-IDF port for a stock Seeed XIAO ESP32-C6 and Wio-WM6180 (MM6108) add-on. It uses encrypted 802.11s peering and BATMAN_V forwarding. The local 2.4 GHz hotspot also lets a phone reach the mesh through NAT. C6 on-air interoperability and two-hop forwarding still require hardware verification.

The application and host test come from [Digitalhour/openmanet-32 at 5976d1d](https://github.com/Digitalhour/openmanet-32/tree/5976d1d8425bb5c53302f3e8703dbadbab780045). See LICENSE and LICENSES. Upstream reports S3 peer tests against OpenMANET 1.8.0 on Heltec HT-HD01 V2. Its [interoperability and security limitations](https://github.com/Digitalhour/openmanet-32/tree/5976d1d8425bb5c53302f3e8703dbadbab780045#status-and-known-gaps) also apply to this port.

## Build and configure

Use ESP-IDF 5.4.4 with its RISC-V toolchain. The first build downloads the pinned Morse Micro component 2.11.2-esp32-2. The component supplies the MM6108 firmware and board calibration. This standalone project uses a 3 MiB factory partition on 4 MiB flash. It omits the S3 PSRAM configuration and uses the standard TCP window defaults.

From the repository root in an activated ESP-IDF shell:

```sh
cd examples/openmanet_c6
idf.py menuconfig
idf.py build
idf.py -p /dev/ttyACM0 flash monitor
```

Select the HaLow country for your deployment before building (default US). Substitute the board's actual serial port. Flashing replaces the firmware on the selected board. The radio profile assigns RESET_N to GPIO0, WAKE to GPIO1, BUSY to GPIO22, SPI SCK/MOSI/MISO/CS to GPIO19/18/20/21 and IRQ to GPIO2. Power save is disabled. The setup LED is GPIO15 and the settings-reset button is BOOT/GPIO9.

With an antenna attached, join the first-boot hotspot ending in `-Setup`, open `http://192.168.4.1`, and sign in as `root` with the initial password `openmanet`. Choose a new password and enter the existing mesh ID and key. Match the country, channel, width, primary width and index on the existing nodes. A five-second BOOT hold during normal operation resets saved app settings.

## Verify range extension

1. Confirm that each OpenMANET endpoint can see the C6 as a peer and BATMAN neighbor. On the OpenWrt nodes check `batctl neighbors` and `batctl originators`.
2. Position endpoints A and B so direct pings fail with the C6 off. Put the C6 within radio range of both.
3. Power it on, wait for routes, ping A from B and B from A, and confirm the selected next hop is the C6. Power it off and check the route disappears. A phone reaching only the C6 dashboard establishes local connectivity only.

The host-side gateway parsing test can be run without a board:

```sh
cc -Wall -Wextra -Werror -Imain tests/gateway_protocol_test.c main/gateway_protocol.c -o /tmp/openmanet-gateway-test
/tmp/openmanet-gateway-test
```
