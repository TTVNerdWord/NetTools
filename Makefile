THEOS_PACKAGE_SCHEME = rootless
export ARCHS = arm64

# Version comes from the control file so there is one place to bump it
# (and Theos does not append a -1 build suffix).
PACKAGE_VERSION := $(shell sed -n 's/^Version: //p' control)

include $(THEOS)/makefiles/common.mk
include $(THEOS_MAKE_PATH)/null.mk

# Theos' rootless scheme adds /var/jb when it packages the staging directory.
ROOT  = $(THEOS_STAGING_DIR)
SHARE = $(ROOT)/usr/local/share/nettools
RUNNER = /var/jb/usr/local/share/nettools/nettools-run
CMDS = lookup nethelp netinfo nettools newdevices pingtool portscan scanip scannet scanos sniff ssdp trace updateoui webid

internal-stage::
	mkdir -p $(SHARE) $(ROOT)/usr/bin
	install -m 755 payload/nettools-run $(SHARE)/nettools-run
	sed 's/^NT_VERSION=.*/NT_VERSION="$(PACKAGE_VERSION)"/' payload/nettools.sh > $(SHARE)/nettools.sh
	chmod 644 $(SHARE)/nettools.sh
	install -m 644 payload/oui.txt $(SHARE)/oui.txt
	install -m 644 payload/settings.default $(SHARE)/settings.default
	for c in $(CMDS); do ln -sf $(RUNNER) $(ROOT)/usr/bin/$$c; done
