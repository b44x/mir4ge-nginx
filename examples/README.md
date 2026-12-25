# Examples

Each directory runs as it is and can be copied. You need Docker with Compose.

| directory | what it is |
|---|---|
| [`compose`](compose) | a static site: start here |
| [`reverse-proxy`](reverse-proxy) | mir4ge in front of your application |
| [`behind-proxy`](behind-proxy) | mir4ge between a load balancer, CDN or Traefik and your application |
| [`wordpress`](wordpress) | WordPress with PHP-FPM and MariaDB |

[`nginx.conf`](nginx.conf) and [`static-site.conf`](static-site.conf) are for
an nginx without Compose; the Docker image contains both.

## Start one

```sh
git clone https://github.com/b44x/mir4ge-nginx
cd mir4ge-nginx/examples/compose
docker compose up -d
```

Open `http://127.0.0.1:8080`. Another port: `PORT=8081 docker compose up -d`.
Only this machine can reach it. To publish a site, add a certificate and
`listen 443 ssl` to `conf.d/site.conf`, or put it behind a proxy that does TLS.
With a proxy in front, take over what [`behind-proxy`](behind-proxy) does:
`compose` and `wordpress` use the tarpit and see only the proxy's address.

## The first day: a dry run

The examples refuse nobody at first. They log who would have been banned:

```sh
curl -i http://127.0.0.1:8080/.env          # 403 from nginx: a real one stays safe
docker compose logs nginx | grep 'banned=yes dry_run=on'
```

After a day of real visitors, look through these lines. Is somebody in them
who was only visiting? [Keeping visitors in](../README.md#keeping-visitors-in)
says what to change.

Then switch it on: in `conf.d/site.conf` change `mir4ge_dry_run on;` to `off`,
and

```sh
docker compose exec nginx nginx -t && docker compose exec nginx nginx -s reload
```

Simulated bans do not carry over: everybody starts without points. Now
`/.env` answers with a decoy, and with the shipped threshold this one request
bans the address for an hour.
If that was you, `docker compose restart nginx` forgets all bans.

A change to `nginx.conf` needs `docker compose up -d --force-recreate nginx`
instead of a reload.

## Your real files

mir4ge does not protect files. In a dry run a trap lets the request through,
and a trap knows only the names on its list. That is why each `site.conf`
denies dot files, backups, dumps and configuration files with nginx's own
`deny all`, whatever mir4ge does. Add the names your site has, and keep
secrets out of the web root in the first place.

## What stays, what goes

| | restart, reload | new containers (`down`, `up`) | `down -v` |
|---|---|---|---|
| your site, WordPress, its database | stay | stay | **deleted** |
| decoys, secret traps, canaries | stay | stay | new ones |
| bans and scores | a reload keeps them, a restart does not | gone | gone |

To update, run `docker compose pull && docker compose up -d`. For a server,
name a version instead of `latest`:
`MIR4GE_IMAGE=ghcr.io/b44x/mir4ge-nginx:0.1.7 docker compose up -d`. Put the
line `MIR4GE_IMAGE=...` in a file `.env` next to `compose.yaml` to keep it.

## Your application (`reverse-proxy`, `behind-proxy`)

Replace the `app` service with yours and set its port in `conf.d/site.conf`.
Banned clients get a plain 403 (`mir4ge_action deny`). Keep that behind a proxy:
the tarpit holds the proxy's connections, and when it drops them, a proxy may
take nginx for down and [refuse other visitors](../README.md#behind-a-reverse-proxy-use-deny),
or send the request again. In a local test Traefik 3.8.2 sent every blocked GET
twice, and each once with `deny`; it did not repeat POSTs.

The answers of mir4ge carry `Cache-Control: no-store`, so that a cache in front
does not give one client's ban to the next visitor. If your CDN is set to ignore
that header, tell it not to cache 403 and 404.

Behind another proxy, mir4ge has to know which address is the client's. Two
things matter, and `behind-proxy` shows both:

- `set_real_ip_from` names your proxy and nobody else. If it trusts more,
  clients choose the address mir4ge sees and can get others banned;
- nothing reaches nginx past the proxy: it has no published port.

The proxy has to add the client to `X-Forwarded-For` or replace the header.
If you skip `set_real_ip_from`, all your visitors are one client, and the
first scanner gets everybody banned.

## WordPress

Open `http://127.0.0.1:8080` and finish the installation. The database
password is made at the first start and is in no file of the example.
WordPress' scheduled work is done by the `cron` service.

`traps-wordpress.conf` and `traps-php.conf` must stay out: they are for sites
without WordPress and ban its visitors and editors.

**This does not protect the login.** mir4ge does not see passwords, and
somebody guessing them at `/wp-login.php` trips no trap. So:

- turn on two-factor authentication for everybody who can publish, with a
  plugin. It is the only one of these that helps against many addresses;
- limit how often one address may post to the login, with nginx's own
  [`limit_req`](https://nginx.org/en/docs/http/ngx_http_limit_req_module.html):

  ```nginx
  # above "server" in conf.d/site.conf
  map "$request_method:$uri" $login {
      default                     "";
      "~^POST:/+wp-login\.php"    $binary_remote_addr;
  }
  limit_req_zone $login zone=login:1m rate=20r/m;

  # inside "server"
  limit_req zone=login burst=20 nodelay;
  limit_req_status 429;
  ```

  This slows guessing down and does not stop it. An office behind one address
  shares the limit. Slow guessing stays below it;
- if you do not use `/xmlrpc.php`, deny it: one request to it can carry many
  guesses.

Site Health may report that WordPress cannot reach itself: inside its
container `127.0.0.1:8080` is nobody. It goes away with a real host name.

## Tests

`make examples` starts all four as described here, with the image built from
this checkout. Each run uses names, ports and a network of its own and removes
only those.
