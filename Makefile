# mir4ge - developer shortcuts (everything runs in Docker)

IMAGE      ?= mir4ge
TEST_IMAGE ?= mir4ge-test
PCRE1_IMAGE ?= mir4ge-test-pcre1
FUZZ_IMAGE ?= mir4ge-fuzz
FUZZ_TIME  ?= 60
SMOKE_PORT ?= 18888

# make test NGINX=1.31.11 NGINX_SHA256=...: another nginx than the Dockerfile's
BUILD_ARGS := $(if $(NGINX),--build-arg NGINX_VERSION=$(NGINX) --build-arg NGINX_SHA256=$(NGINX_SHA256))

# each build leaves the previous image behind untagged: drop those of
# mir4ge, and only those
PRUNE = docker image prune -f --filter label=$(1) >/dev/null

.PHONY: test test-pcre1 fuzz release smoke examples fail2ban clean

## build nginx + mir4ge with ASan/UBSan and run the test suite
test:
	docker build $(BUILD_ARGS) --target test -t $(TEST_IMAGE) .
	$(call PRUNE,mir4ge.build=test)
	docker run --rm -w /build/nginx $(TEST_IMAGE) sh -ec '\
	  ./configure --without-http_rewrite_module --without-pcre \
	    --with-compat --add-dynamic-module=/build/mir4ge >/dev/null && \
	  make modules CC="cc -Wconversion -Wshadow"'
	docker run --rm $(TEST_IMAGE)

## the same suite with an nginx built with the old PCRE (libpcre.so.3)
test-pcre1:
	docker build $(BUILD_ARGS) --build-arg TEST_DEBIAN=bookworm-slim \
	  --build-arg PCRE_PACKAGE=libpcre3-dev \
	  --build-arg PCRE_OPTIONS="--without-pcre2 --with-pcre-jit" \
	  --target test -t $(PCRE1_IMAGE) .
	$(call PRUNE,mir4ge.build=test)
	docker run --rm $(PCRE1_IMAGE) sh -ec 'ldd $$NGINX_BIN | grep -F libpcre.so.3'
	docker run --rm $(PCRE1_IMAGE)

## libFuzzer with ASan/UBSan: request handling and the shared zone,
## FUZZ_TIME seconds each; a crash prints the input that caused it
fuzz:
	docker build --target fuzz -t $(FUZZ_IMAGE) .
	$(call PRUNE,mir4ge.build=fuzz)
	docker run --rm $(FUZZ_IMAGE) sh -c '\
	  run() { \
	    echo "$$1: $(FUZZ_TIME)s"; \
	    if ! /build/$$@ -max_total_time=$(FUZZ_TIME) -print_final_stats=1 \
	         >/tmp/out 2>&1; then tail -60 /tmp/out; exit 1; fi; \
	    grep -E "^stat::(number_of_executed_units|peak_rss_mb)" /tmp/out; \
	  }; \
	  run fuzz_request -dict=/build/tests/fuzz/request.dict -max_len=6000 && \
	  run fuzz_zone -max_len=4096'

## official nginx image with the module, rules and decoys installed
release:
	docker build $(BUILD_ARGS) --target release -t $(IMAGE) .
	$(call PRUNE,org.opencontainers.image.source=https://github.com/b44x/mir4ge-nginx)

## start every directory of examples/ with the release image and use it
examples: release
	MIR4GE_IMAGE=$(IMAGE) python3 -B tests/test_examples.py
	MIR4GE_IMAGE=$(IMAGE) python3 -B tests/test_upgrade.py

## contrib/fail2ban with the distribution's fail2ban, scanned from outside
fail2ban: release
	MIR4GE_IMAGE=$(IMAGE) python3 -B contrib/fail2ban/test_fail2ban.py

## start the release image with examples/nginx.conf and poke it
smoke: release
	@docker rm -f mir4ge-smoke >/dev/null 2>&1 || true
	docker run -d --name mir4ge-smoke -p 127.0.0.1:$(SMOKE_PORT):80 $(IMAGE)
	@sleep 2
	@set -e; \
	  s=$$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:$(SMOKE_PORT)/); \
	  echo "GET /       -> $$s"; test "$$s" = 200; \
	  s=$$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:$(SMOKE_PORT)/.env); \
	  echo "GET /.env   -> $$s (decoy)"; test "$$s" = 200; \
	  t=$$(date +%s); \
	  s=$$(curl -s -m 45 -o /dev/null -w '%{http_code}' http://127.0.0.1:$(SMOKE_PORT)/ || true); \
	  t=$$(( $$(date +%s) - t )); \
	  echo "GET / again -> $$s after $${t}s (banned: tarpit, then dropped)"; \
	  test "$$s" = 000; test "$$t" -ge 10; \
	  docker logs mir4ge-smoke 2>&1 | grep 'mir4ge: trap' || true; \
	  docker rm -f mir4ge-smoke >/dev/null
	@echo "smoke test passed"

clean:
	-docker rm -f mir4ge-smoke
	-docker rmi $(IMAGE) $(TEST_IMAGE) $(PCRE1_IMAGE) $(FUZZ_IMAGE)

.PHONY: docs docs-check
## regenerate or verify the GitHub Pages reference and benchmarks
docs:
	python3 -B tools/build-docs

docs-check:
	python3 -B tools/build-docs --check
	python3 tools/docs/check-site.py
	python3 -B tools/docs/check-links.py
