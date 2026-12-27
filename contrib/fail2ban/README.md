# mir4ge and fail2ban

mir4ge notes who asked for what; fail2ban decides and bans, in the firewall. **From
then on people are banned for real, although your server says `detect`.** That mode
only keeps mir4ge from banning.

Together they give you what mir4ge has not: taking back a single ban, an
exception list for all sites, longer bans for those who return, mails, and bans
that outlive a restart of nginx.

| | mir4ge alone, `block.conf` | `detect.conf` with fail2ban |
|---|---|---|
| the ban starts | with the next request | when fail2ban has read the log, about a second later |
| covers | the sites that share the zone | ports 80 and 443 of this server: **all its sites**, whoever they belong to |
| IPv6 | the network of the client, a /64 unless `ipv6_prefix` says otherwise | the one address |
| behind a proxy or CDN | works, with the realip module | **does nothing**: the firewall sees the proxy |
| one hit | bans | does not: two in ten minutes do |
| undo | restart nginx: all bans | `fail2ban-client set mir4ge unbanip ADDRESS` |

**Behind a proxy use `block.conf`, not this.** With the realip module fail2ban would
ban addresses that never reach your firewall; without it, it would ban your proxy,
and all visitors with it. nginx in Docker with a published port is not
covered here either: that traffic does not pass the chain fail2ban fills.

**On a server with sites of several owners use `block.conf` with a
[zone for each](../../README.md#detect-then-block), not this.** A firewall cannot
tell the sites apart.

## Set it up

You need nginx with [`modes.conf` and `detect.conf`](../../README.md#detect-then-block),
fail2ban 1.0 or later and nftables. First let nginx write a log for fail2ban. Copy
`hits.conf` from this directory to `/etc/nginx/mir4ge/`, and in `http`, below
`include mir4ge/modes.conf;`:

```nginx
include mir4ge/hits.conf;
access_log /var/log/nginx/access.log;           # the one you have
access_log /var/log/nginx/mir4ge-hits.log mir4ge_hits if=$mir4ge_hit;
```

**An `access_log` in a server or a location replaces these two.** What is caught
there is not in the file, and fail2ban never hears of it. Look for them:

```sh
nginx -T 2>/dev/null | grep -nE '^# configuration file|access_log'
```

Add the second line wherever you find one, and put it in place of `access_log off;`.
A usual place is `location ~ /\. { deny all; access_log off; }`, just where scanners
go. Then `nginx -t` and reload.

Now ask **every one of your sites** for `/.env` and `/.git/index` from outside, say
from a phone on mobile data. For each there should be a line **with the address of
that phone**. Is it the address of a proxy, a CDN or Docker? Stop here. As root, in
this directory:

```sh
install -m 644 filter-mir4ge.conf /etc/fail2ban/filter.d/mir4ge.conf
install -m 644 jail-mir4ge.conf /etc/fail2ban/jail.d/mir4ge.conf
fail2ban-client -t && systemctl restart fail2ban
```

Your own addresses first: `ignoreip` in the section `[DEFAULT]` of
`/etc/fail2ban/jail.local` holds for this jail too, as for all others. To see what it would have done with the log you have:

```sh
fail2ban-regex /var/log/nginx/mir4ge-hits.log mir4ge
```

**Why not the error log?** Anybody can write lines into it. nginx copies the path
of a missing file there as it is, line breaks included, and a web application may
do the same. A filter on the error log would let strangers have any address banned.
The log above holds only what nginx and mir4ge found out themselves.

## Every day

```sh
fail2ban-client status mir4ge                  # who is banned
fail2ban-client set mir4ge unbanip 192.0.2.7   # let one back in
fail2ban-client set mir4ge unbanip 2001:db8:1:2::7
grep ' 192.0.2.7 ' /var/log/nginx/mir4ge-hits.log   # why
```

Everybody back in, at once:

```sh
fail2ban-client unban --all && fail2ban-client stop mir4ge
```

`stop` alone is not enough: fail2ban remembers bans and brings them back when it
starts again. `--all` means the bans of your other jails too, such as the one for SSH.
Once the cause is found, `systemctl restart fail2ban` switches the jail on again.

**IPv6 is banned one address at a time.** mir4ge counts a whole network as one client,
and which one depends on `ipv6_prefix`. A log line cannot say that, so fail2ban bans
less, never more. The price: a scanner that changes its address within its network
gets two hits with each. Where that matters, use `block.conf`.

## A message for the rare ones

The jail `mir4ge-signal` is off. It bans nobody and sends a mail when somebody
used a secret from a decoy, asked for the path only the decoy names, or went
where only your `robots.txt` leads. Set `enabled = true` and `destemail`. The mail
says "has just been banned": those are fail2ban's words, this jail bans nobody. It is
a strong hint and no proof: whoever read the decoy can make others follow a link
with the secret in it.

## What it does not do

- Bursts of missing pages do not ban: visitors cause them too.
- A secret in the body of a request, such as a password from a decoy typed into
  a login form, is not seen by mir4ge.
- It cannot tell who wanted a request. Two images on somebody else's page make a
  visitor's browser ask for two traps, and that visitor is banned. Keep `bantime`
  short where visitors matter more than scanners.

## Remove it

Before you delete `mir4ge-hits.log`: fail2ban does not start when the log of a jail
is missing, and then your other jails, such as the one for SSH, are gone as well.

```sh
fail2ban-client stop mir4ge
rm /etc/fail2ban/jail.d/mir4ge.conf /etc/fail2ban/filter.d/mir4ge.conf
systemctl restart fail2ban
```

## Tests

`make fail2ban` installs it as described here next to an nginx with mir4ge, in
Docker, and scans it from another container.
