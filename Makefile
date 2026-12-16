# mir4ge - developer shortcuts (everything runs in Docker)

IMAGE      ?= mir4ge
TEST_IMAGE ?= mir4ge-test
SMOKE_PORT ?= 18888

.PHONY: test release smoke clean

## build nginx + mir4ge with ASan/UBSan and run the test suite
test:
	docker build --target test -t $(TEST_IMAGE) .
	docker run --rm -w /build/nginx $(TEST_IMAGE) sh -ec '\
	  ./configure --without-http_rewrite_module --without-pcre \
	    --with-compat --add-dynamic-module=/build/mir4ge >/dev/null && \
	  make modules CC="cc -Wconversion -Wshadow"'
	docker run --rm $(TEST_IMAGE)

## official nginx image with the module, rules and decoys installed
release:
	docker build --target release -t $(IMAGE) .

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
	-docker rmi $(IMAGE) $(TEST_IMAGE)
