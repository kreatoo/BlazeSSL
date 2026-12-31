CARGO ?= cargo
NFPM ?= nfpm
CARGOFLAGS += --locked

# The crypto engine: aws-lc (the default) or ring. See src/engine.rs.
ENGINE ?= aws-lc
ifeq ($(ENGINE),aws-lc)
else ifeq ($(ENGINE),ring)
	CARGOFLAGS += --no-default-features --features engine-ring
else
$(error ENGINE must be aws-lc or ring, not '$(ENGINE)')
endif

# The ABI (SONAME major) comes from the OpenSSL headers pkg-config finds.
OPENSSL_VERSION := $(shell pkg-config --modversion openssl 2>/dev/null)
SSL_ABI := $(firstword $(subst ., ,$(OPENSSL_VERSION)))
BLAZESSL_ABI ?= $(SSL_ABI)
export BLAZESSL_ABI

CFLAGS := -Werror -Wall -Wextra -Wpedantic -g $(shell pkg-config --cflags openssl)
PROFILE := debug

ifeq ($(PROFILE), debug)
	CFLAGS += -fsanitize=address -fsanitize=undefined
	LDFLAGS += -fsanitize=address -fsanitize=undefined
endif

ifeq ($(PROFILE), release)
	CFLAGS += -O3
	CARGOFLAGS += --release
endif

ifneq (,$(TARGET))
	PROFILE := $(TARGET)/$(PROFILE)
	CARGOFLAGS += --target $(TARGET)
endif

SSL_ABI_VALID := $(filter 3 4,$(SSL_ABI))
SSL_LIB = target/$(PROFILE)/libssl.so.$(if $(SSL_ABI_VALID),$(SSL_ABI),unknown)

.PHONY: check-openssl
check-openssl:
	@test -n "$(SSL_ABI_VALID)" || { \
		echo "error: could not determine OpenSSL ABI from pkg-config (version '$(OPENSSL_VERSION)', expected 3 or 4)" >&2; \
		exit 1; \
	}

all: check-openssl target/ciphers target/client target/config target/constants target/engine target/server $(SSL_LIB)

test: all
	${CARGO} test $(CARGOFLAGS)

integration: all
	${CARGO} test $(CARGOFLAGS) -- --ignored

# The same command as the documentation job in CI. Warnings are errors.
doc: check-openssl
	RUSTDOCFLAGS="-D warnings" ${CARGO} doc --locked --no-deps --document-private-items

target:
	mkdir -p $@

$(SSL_LIB): target/$(PROFILE)/libssl.so
	cp -v $< $@

target/$(PROFILE)/libssl.so: build.rs Cargo.toml Cargo.lock $(wildcard src/*.rs src/*/*.rs abi/*)
	${CARGO} build $(CARGOFLAGS)

target/%.o: tests/%.c tests/helpers.h | target
	$(CC) -o $@ -c $< $(CFLAGS)

target/ciphers: target/ciphers.o
	$(CC) -o $@ $^ $(LDFLAGS) $(shell pkg-config --libs openssl)

target/client: target/client.o
	$(CC) -o $@ $^ $(LDFLAGS) $(shell pkg-config --libs openssl)

target/config: target/config.o
	$(CC) -o $@ $^ $(LDFLAGS) $(shell pkg-config --libs openssl)

target/constants: target/constants.o
	$(CC) -o $@ $^ $(LDFLAGS) $(shell pkg-config --libs openssl)

target/engine: target/engine.o
	$(CC) -o $@ $^ $(LDFLAGS) $(shell pkg-config --libs openssl)

target/server: target/server.o
	$(CC) -o $@ $^ $(LDFLAGS) $(shell pkg-config --libs openssl)

clean:
	rm -rf target

format:
	find src tests \
		-name '*.[c|h]' | \
		xargs clang-format -i
	admin/format

format-check:
	find src tests \
		-name '*.[c|h]' | \
		xargs clang-format --dry-run -Werror -i

package: package-deb package-rpm

package-deb: check-openssl dist/nfpm.yaml target/release/libssl.so.$(SSL_ABI) target/VERSION
	mkdir --parents target/dist
	env VERSION=$(shell $(CARGO) get package.version) \
	    VERSION_PRERELEASE=$(shell $(CARGO) get package.version --pre) \
	    SSL_ABI=$(SSL_ABI) \
	    $(NFPM) package --config $< --target target/dist --packager deb

package-rpm: check-openssl dist/nfpm.yaml target/release/libssl.so.$(SSL_ABI) target/VERSION
	mkdir --parents target/dist
	env VERSION=$(shell $(CARGO) get package.version) \
	    VERSION_PRERELEASE=$(shell $(CARGO) get package.version --pre) \
	    SSL_ABI=$(SSL_ABI) \
	    $(NFPM) package --config $< --target target/dist --packager rpm

target/VERSION: ALWAYS
	echo "This is rustls-libssl `git describe --always`\nDate: `date`\nIncorporating:" > $@
	$(CARGO) tree >> $@

test-package: test-package-deb-22 test-package-deb-24 test-package-fedora-40

test-package-deb-22: package-deb
	mkdir --parents target/dist/test/ubuntu-22
	cp target/dist/rustls-libssl_*.deb \
	    dist/test/deb-ubuntu-22/* \
	    test-ca/rsa/server.key \
	    test-ca/rsa/server.cert \
	    test-ca/rsa/ca.cert \
	    target/dist/test/ubuntu-22
	docker build --tag $@ target/dist/test/ubuntu-22
	cd target/dist/test/ubuntu-22 && ./run-test.sh $@

test-package-deb-24: package-deb
	mkdir --parents target/dist/test/ubuntu-24
	cp target/dist/rustls-libssl_*.deb \
	    dist/test/deb-ubuntu-22/* \
	    test-ca/rsa/server.key \
	    test-ca/rsa/server.cert \
	    test-ca/rsa/ca.cert \
	    target/dist/test/ubuntu-24
	# copy deb-ubuntu-24 files on top of -22 ones
	cp dist/test/deb-ubuntu-24/* \
	    target/dist/test/ubuntu-24
	docker build --tag $@ target/dist/test/ubuntu-24
	cd target/dist/test/ubuntu-24 && ./run-test.sh $@

test-package-fedora-40: package-rpm
	mkdir --parents target/dist/test/fedora-40
	cp target/dist/rustls-libssl-*.rpm \
	    dist/test/deb-ubuntu-22/* \
	    test-ca/rsa/server.key \
	    test-ca/rsa/server.cert \
	    test-ca/rsa/ca.cert \
	    target/dist/test/fedora-40
	# copy rpm-fedora-40 files on top of deb-ubuntu-22 ones
	cp dist/test/rpm-fedora-40/* \
	    target/dist/test/fedora-40
	docker build --tag $@ target/dist/test/fedora-40
	cd target/dist/test/fedora-40 && ./run-test.sh $@

# The clippy check of CI, with the chosen engine. Warnings are errors.
clippy: check-openssl
	${CARGO} clippy --no-deps --all-targets $(CARGOFLAGS) -- -D warnings -A unknown-lints

ALWAYS: ;

.PHONY: all clean test integration clippy doc format format-check package package-deb package-rpm ALWAYS test-package test-package-deb check-openssl
