# Examples

Each directory runs as it is and can be copied. You need Docker with Compose.

| directory | what it is |
|---|---|
| [`compose`](compose) | a static site: start here |
| [`reverse-proxy`](reverse-proxy) | mir4ge in front of your application |
| [`behind-proxy`](behind-proxy) | mir4ge between a load balancer, CDN or Traefik and your application |
| [`nginx-proxy-manager`](nginx-proxy-manager) | several services at home behind Nginx Proxy Manager |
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
With a proxy in front, take over what [`behind-proxy`](behind-proxy) does about
addresses and caches: `compose` and `wordpress` would see only the proxy.

## The first days: detect

The examples refuse nobody at first. They serve decoys and log who takes them:

```sh
curl -i http://127.0.0.1:8080/.env          # a decoy, made for this installation
docker compose logs nginx | grep 'mir4ge: '
```

After some days of real visitors, look through these lines. Is somebody in them
who was only visiting? [Keeping visitors in](../README.md#keeping-visitors-in)
says what to change.

### Before you write `block-docker`

Does mir4ge see who is who? Open the site from two places, say from home and from a
phone on mobile data, and look:

```sh
docker compose logs --no-log-prefix nginx | grep -oE '^[0-9a-f.:]+ - .* mir4ge=[a-z_]+' | awk '{print $1, $NF}' | sort | uniq -c
```

You should find both addresses. If everybody has the same private one, such as
`172.18.0.1`, Docker hides your visitors (Docker Desktop, rootless Docker, IPv6
without an IPv6 network), or a proxy is in front that `conf.d/site.conf` does not
know. mir4ge cannot tell them apart then: stay in `detect`. `block-docker` would ban
nobody. Plain `block` would **close the site to everybody** with the first scanner,
because all of them share that address.

**Do you have a `mir4ge_allow` in a location?** It replaces the list of the server, and
with it what `block-docker` lets in. Add `include mir4ge/allow-private.conf;` to that
location, or the address all visitors share can be banned there:

```sh
docker compose exec nginx nginx -T 2>/dev/null | grep -nE '^# configuration file|location|mir4ge_allow|allow-private'
```

**Does your site have IPv6?** Look from there as well. Docker without an IPv6 network
shows those visitors with its own address, and `block-docker` bans none of them. Give
Docker an IPv6 network, or publish the port on IPv4 only: `"0.0.0.0:80:80"`.

(In `nginx-proxy-manager` the service is called `mir4ge`, here and below.)

### Switch it on

In `conf.d/site.conf` write `block-docker` in place of `detect`, and

```sh
docker compose exec nginx nginx -t && docker compose exec nginx nginx -s reload
```

Everybody starts without points. Whoever asks for `/.env` and then for `/.git/config` still gets
both decoys, and after that its address gets 403 for ten minutes. If that was you, `docker compose restart
nginx` forgets all bans. From this machine itself you will not be banned: Docker
shows your requests as its own.

A change to `nginx.conf` needs `docker compose up -d --force-recreate nginx`
instead of a reload.

## Your real files

mir4ge does not protect files: it knows only the names on its list, and in
`detect` it refuses nothing. That is why each `site.conf` denies dot
files, backups, dumps and configuration files with nginx's own `deny all`. Add
the names your site has, and keep secrets out of the web root in the first place.

In front of an application (`reverse-proxy`, `behind-proxy`,
`nginx-proxy-manager`) this covers the top of the site only. Further down, such
names can be files people keep there: a `.git` folder synced to Nextcloud, or
`.env.example` in a Gitea repository.

## What stays, what goes

| | restart, reload | new containers (`down`, `up`) | `down -v` |
|---|---|---|---|
| your site, WordPress, its database | stay | stay | **deleted** |
| decoys and the markers in them | stay | stay | new ones |
| bans and scores | a reload keeps them, a restart does not | gone | gone |

To update, run `docker compose pull && docker compose up -d`. For a server,
name a version instead of `latest`:
`MIR4GE_IMAGE=ghcr.io/b44x/mir4ge-nginx:0.2.0 docker compose up -d`, not an
older one, which lacks the modes. Put the
line `MIR4GE_IMAGE=...` in a file `.env` next to `compose.yaml` to keep it.

## Your application (`reverse-proxy`, `behind-proxy`)

Replace the `app` service with yours and set its port in `conf.d/site.conf`.
WebSockets and large uploads pass, 20 at a time for each visitor (`limit_conn`): a slow
upload holds a connection of the application. Slow downloads do too, and have no limit
here.

`block-docker` answers with a plain 403. Keep that behind a proxy: the tarpit holds the
proxy's connections, and when it drops them, a proxy may take nginx for down and
[refuse other visitors](../README.md#behind-a-reverse-proxy-use-deny), or send the request
again. In a local test Traefik 3.8.2 sent every blocked GET twice, and each once with
`deny`; it did not repeat POSTs.

Here decoys, traps and bans carry `Cache-Control: no-store`, so that a cache in front
does not give one client's ban to the next visitor. mir4ge itself adds it to a ban only. For
decoys and traps `conf.d/site.conf` does: take those lines over into a configuration of
your own. If your CDN is set to ignore
that header, tell it not to cache 403 and 404.

Behind another proxy, mir4ge has to know which address is the client's. Three
things matter, and `behind-proxy` shows them:

- `set_real_ip_from` names your proxy and nobody else. If it trusts more,
  clients choose the address mir4ge sees and can get others banned;
- nothing reaches nginx past the proxy: it has no published port;
- `mir4ge_allow` names the proxy too. When it asks without the header, as health checks
  do, mir4ge sees the proxy itself, and must not ban it.

The proxy has to add the client to `X-Forwarded-For` or replace the header.
If you skip `set_real_ip_from`, all your visitors are one client, and the
first scanner gets everybody banned.

### A CDN in front of it

**An address of your CDN says that a request came through the CDN. It does not say
through whose account.** Other customers of the CDN use the same addresses, so what is
below keeps your visitors apart from each other; it does not keep strangers out.

client → CDN → load balancer → nginx with mir4ge: now `X-Forwarded-For` reads
`client, CDN`, and with the load balancer alone in `set_real_ip_from`, mir4ge would
take a server of the CDN for the client and **ban everybody who comes through it**.
`block-docker` does not help: these addresses are not private. So, in
`conf.d/site.conf`:

1. Name **all** ranges your CDN publishes, IPv4 and IPv6, with `set_real_ip_from`.
   `real_ip_recursive on` is there already: it goes back through the header to the
   first address that is none of them.
2. Name the same ranges with `mir4ge_allow`. Your own `mir4ge_allow` in a `location`
   needs them again.
3. Look whether each of the two on the way **adds** the address it sees to
   `X-Forwarded-For`. Then it does no harm when a client sends such a header itself,
   or goes to the load balancer without the CDN: the last address that is none of these
   counts, and that is the one it really came from. The exception is the one above: a
   program that another customer runs at the CDN can send you any header, and so any
   address. If your CDN offers a certificate or a secret to prove that a request came
   through your account, let the load balancer ask for it.
4. Do not use a header of the CDN alone, such as `CF-Connecting-IP`, unless your load
   balancer lets in nobody but the CDN. Anybody else could write it.
5. Before `block-docker`, look [who is who](#before-you-write-block-docker). An address
   of the CDN in that list means a range is missing. Look again when the CDN announces
   new ranges: with a missing one, visitors who come through it share an address.

## Nginx Proxy Manager

One mir4ge for all your services, behind the Nginx Proxy Manager that keeps your
names and certificates. It stays the image it is.

1. `docker compose up -d` in `nginx-proxy-manager`, then make your account at
   `http://127.0.0.1:8181`.
2. Add a proxy host for each name: forward to `10.213.84.3`, port `80`, with
   *Websockets Support* on. Leave *Cache Assets* off. Certificates work as ever.
3. Put your services into `compose.yaml` and their names into the list
   `conf.d/services.conf`.

### You run Nginx Proxy Manager already?

Your Compose files stay as they are, and nothing goes through mir4ge until you say so.
All of this happens in the directory where your `compose.yaml` or `docker-compose.yml` is.

1. Put what mir4ge needs into a new directory `mir4ge`, away from files of yours that may
   have the same names:

   ```sh
   E=~/mir4ge-nginx/examples/nginx-proxy-manager      # where you cloned it
   mkdir mir4ge && cp -r "$E/add-to-existing.yaml" "$E/nginx.conf" "$E/bypass.conf" "$E/conf.d" "$E/npm" mir4ge/
   ```

   `File exists`? Then nothing was copied. See what you have there, and do not go on over it.
2. In `mir4ge/add-to-existing.yaml`, change `npm:` to the name your service has. Then look for a
   `server_proxy.conf` of your own, with that name in place of `npm`:
   `docker compose exec npm cat /data/nginx/custom/server_proxy.conf`. `No such file`? Go on. You
   have one? Then leave out `volumes` for this service, or yours would no longer be read, and add
   the last line of `mir4ge/npm/server_proxy.conf` to yours. Other files there stay as they are.
3. Tell Compose about the new file. `docker compose ls` shows under `CONFIG FILES` which ones you
   use now. Write them into the file `.env`, in the same order and with the new one last:

   ```sh
   COMPOSE_FILE=compose.yaml:mir4ge/add-to-existing.yaml
   ```

   or, with an override of your own,

   ```sh
   COMPOSE_FILE=docker-compose.yml:docker-compose.override.yml:mir4ge/add-to-existing.yaml
   ```

   **A file that is not in this list no longer counts**, and its settings are gone. Is there a
   line `COMPOSE_FILE` already? Add to its end. Every `docker compose` in this directory now uses
   the whole list, also the commands below. Not so with `-f`, or in a program that names the files
   itself, such as Portainer: that is not tested here.
4. Put one service into the list `mir4ge/conf.d/services.conf`, with the host and port its
   proxy host has now. Begin with one you can do without.
5. `docker compose config --quiet && docker compose up -d`. This restarts Nginx Proxy Manager
   once. All proxy hosts work as before, and your own settings hold.
6. In Nginx Proxy Manager, change that proxy host to `10.213.84.3`, port `80`. The
   address and not the name `mir4ge`, or all visitors look like one. Does the
   service work, with its app and its uploads? Then the next one.

Where this page says `conf.d/site.conf`, yours is `mir4ge/conf.d/site.conf`.

To go back, change the proxy host back: the services never moved. To be rid of it:

1. Change all of them back.
2. `docker compose --profile bypass rm -sf mir4ge mir4ge-bypass`
3. Take `:mir4ge/add-to-existing.yaml` out of the line in `.env`, or the whole line if you wrote
   it for mir4ge. Delete `.env` only if there was none before.
4. Did you add the line `set_real_ip_from 255.255.255.255;` to a `server_proxy.conf` of
   your own? Take out that line, and keep the file. If you leave the line in, Nginx Proxy
   Manager believes no proxy that you put in front of it later, and all visitors have that
   proxy's address. You had no such file? Then there is nothing to do: an empty one stays
   in `/data/nginx/custom` and does nothing.
5. `docker compose up -d`. This restarts Nginx Proxy Manager once, with your files alone.
6. Delete the directory `mir4ge`. Two volumes, with names that end in `_mir4ge-fake` and
   `_mir4ge-local`, and the network that ends in `_mir4ge-edge` stay until you remove them with
   `docker volume rm` and `docker network rm`.

### Everything is down

mir4ge stands in front of all services you sent through it: when it does not run, they
do not answer (`502`). This puts a plain nginx in its place, with the same address and
the same list. Nothing has to be changed in Nginx Proxy Manager:

```sh
docker compose stop mir4ge
docker compose --profile bypass up -d --no-deps mir4ge-bypass
```

Your services are back, without mir4ge, also after a reboot. Now take your time:

```sh
docker compose logs --tail 20 mir4ge
docker compose --profile bypass exec mir4ge-bypass nginx -t -c /etc/nginx/mir4ge.conf
```

The first says why it stopped, the second whether your files are right now. Then back:

```sh
docker compose --profile bypass rm -sf mir4ge-bypass
docker compose up -d mir4ge
```

`mir4ge` runs, but everybody gets 403? Write `detect` in place of `block-docker` in
`conf.d/site.conf`, and reload it as [above](#switch-it-on). Neither helps? Then it is not mir4ge:
look at `docker compose logs --tail 20 npm` and at the service itself.

Try the first two blocks once while all is well.

Uploads above 2000 MB are refused by Nginx Proxy Manager itself.

Before `block-docker`, look [who is who](#before-you-write-block-docker), with the
service name `mir4ge` in the command.

**Scanners that ask for your bare address** instead of a name get the default page of
Nginx Proxy Manager. mir4ge does not see them, and does not ban them either.

**Keep `server_proxy.conf` in `npm`.** Without it Nginx Proxy Manager believes the
header `X-Real-IP` when a private address sends it. Anybody in your network could
then claim to be somebody else and get them banned.

A ban on one service is a ban on all of them. Files and sync clients are fine:
opening `.env.example` in Gitea or syncing a `.git` folder to Nextcloud scores
nothing. If you want a service left alone altogether, give it a `server` block of
its own without mir4ge.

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

`make examples` starts all of them as described here, with the image built from
this checkout. Each run uses names, ports and a network of its own and removes
only those.
