# a02s-monitor-kernel

Custom kernel build for the **Samsung Galaxy A02s (SM-A025F, codename a02q)**, based on the
official Samsung Open Source Release for firmware **A025FXXS8CYC3** (Android 12).

Goal: enable **WiFi monitor mode** via the open-source `wcn36xx` driver.

The kernel source is stored here as split tarball parts (`Kernel.tar.gz.part*`) because a
single file would exceed GitHub's 100 MB limit. The GitHub Actions workflow reassembles them,
verifies the SHA-256, extracts the tree, and builds `arch/arm64/boot/Image` with
`a02q_cis_open_defconfig`.

Source: Samsung Open Source Release Center — `SM-A025F_CIS_12_Opensource.zip`.
