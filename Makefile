FOUNDATION ?= foundation
FOUNDATIONC ?= foundationc
PREFIX ?= /usr
BUILD := $(CURDIR)/build
PACKAGES := settings core sintykey-tpm sintykey libsintykey pam_sinty

.PHONY: all test lint install clean

all:
	mkdir -p $(BUILD)
	cd sintykey && $(FOUNDATION) build . -o $(BUILD)/sintykey
	cd sintykey-tpm && $(FOUNDATION) build . -o $(BUILD)/sintykey-tpm
	cd libsintykey && $(FOUNDATION) check . && \
		$(FOUNDATIONC) build-library . -o $(BUILD)/libsintykey-shared --kind shared && \
		$(FOUNDATIONC) build-library . -o $(BUILD)/libsintykey-static --kind static --pic
	cd pam_sinty && $(FOUNDATION) check . && \
		$(FOUNDATIONC) build-library . -o $(BUILD)/pam_sinty --kind shared

test:
	cd core && $(FOUNDATION) test .
	cd sintykey && $(FOUNDATION) test .

lint:
	for package in $(PACKAGES); do \
		(cd $$package && $(FOUNDATIONC) imports --check . && \
			$(FOUNDATIONC) format --check . && $(FOUNDATIONC) lint .) || exit 1; \
	done

install: all
	install -Dm755 $(BUILD)/sintykey $(DESTDIR)$(PREFIX)/bin/sintykey
	install -Dm755 $(BUILD)/sintykey-tpm $(DESTDIR)$(PREFIX)/libexec/sintykey-tpm
	install -Dm755 $(BUILD)/pam_sinty/lib/libpam_sinty.so $(DESTDIR)$(PREFIX)/lib/security/pam_sinty.so
	install -Dm755 $(BUILD)/libsintykey-shared/lib/libsintykey.so.1 $(DESTDIR)$(PREFIX)/lib/libsintykey.so.1
	ln -sf libsintykey.so.1 $(DESTDIR)$(PREFIX)/lib/libsintykey.so
	install -Dm644 $(BUILD)/libsintykey-static/lib/libsintykey.a $(DESTDIR)$(PREFIX)/lib/libsintykey.a
	install -Dm644 libsintykey/native/libsintykey.h $(DESTDIR)$(PREFIX)/include/libsintykey.h
	install -Dm644 libsintykey/sintykey.vapi $(DESTDIR)$(PREFIX)/share/vala/vapi/sintykey.vapi

clean:
	rm -rf $(BUILD)
