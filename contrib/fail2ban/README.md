# mir4ge and fail2ban

An optional second step, for those who come back. mir4ge bans on its own, for ten
minutes, and that can be [all you need](#switch-it-on). Who returns after such a ban and has to be
banned again, fail2ban can keep out in the firewall: longer, and from the whole server.
**Nothing here bans anybody until you switch it on**, and then you choose what it goes by:

| | with your site in `block` | with your site in `detect` |
|---|---|---|
| the jail as it comes | off | off |
| switched on | mir4ge had to ban them a second time within an hour: out for an hour | **bans nobody**: `detect` stays what it says |
| switched on with `mode=detect` | also counts what mir4ge only notes | **bans people whom mir4ge lets in**, after two hits |

It gives you what mir4ge has not: taking back a single ban, an exception list for all
sites, longer bans for those who return, mails, and bans that outlive a restart of nginx.

| | mir4ge alone, `block.conf` | fail2ban on top |
|---|---|---|
| the ban starts | with the next request | about a second after mir4ge began its second ban |
| covers | the sites that share the zone | [the whole server](#one-site-or-the-whole-server) |
| they see | a 403 | nothing: the connection is refused |
| IPv6 | the network of the client, a /64 unless `ipv6_prefix` says otherwise | the one address |
| behind a proxy or CDN | works, with the realip module | **does nothing**: the firewall sees the proxy |
| nginx is reloaded, or restarted | bans stay, or are forgotten | bans stay |
| undo | restart nginx: all bans | `fail2ban-client set mir4ge unbanip ADDRESS` |

**Behind a proxy use `block.conf` alone, not this.** With the realip module fail2ban would
ban addresses that never reach your firewall; without it, it would ban your proxy,
and all visitors with it. nginx in Docker with a published port is not
covered here either: that traffic does not pass the chain fail2ban fills.

### One site, or the whole server

mir4ge decides for each request and knows the site. A firewall sees an address and a port:

| after a ban for a trap on `shop` | mir4ge | the firewall |
|---|---|---|
| `shop`, and sites in the same zone | 403 | closed |
| a site with a zone of its own | open | **closed** |
| a site in `detect`, or without mir4ge | open | **closed** |
| other ports, such as SSH | open | open |
| HTTP/3 | 403 | open, unless you say `protocol = tcp,udp` |

So switch it on for a server with one site, or where one rule for all of them is what you
want. **On a server with sites of several owners use `block.conf` with a
[zone for each](../../README.md#detect-then-block), not this.**

## Set it up

You need nginx with [`modes.conf` and a mode](../../README.md#detect-then-block),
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

The jail is there now, and off.

## Switch it on

First see whether you need it. This lists the addresses mir4ge banned, and how often:

```sh
grep -hE ' mir4ge \S+ (trap|ban) ban=new ' /var/log/nginx/mir4ge-hits.log | awk '{print $3}' | sort | uniq -c | sort -rn | head
```

Is it `1` everywhere, after some weeks in `block`? Then nobody came back, the jail would have
nothing to do, and mir4ge alone is enough.

Your own addresses first: `ignoreip` in the section `[DEFAULT]` of
`/etc/fail2ban/jail.local` holds for this jail too, as for all others. Then look what
it would find in the log you have, line by line:

```sh
fail2ban-regex --print-all-matched /var/log/nginx/mir4ge-hits.log mir4ge
fail2ban-regex --print-all-matched /var/log/nginx/mir4ge-hits.log 'mir4ge[mode=detect]'
```

Your decision goes into a file of its own, `/etc/fail2ban/jail.d/mir4ge.local`. A newer
`mir4ge.conf` does not change it.

**For a site in `block`:** mir4ge bans for ten minutes, and who comes back for more is
kept out by the firewall.

```ini
[mir4ge]
enabled = true
```

**Does your nginx answer HTTP/3** (`listen ... quic`)? That is UDP, which the jail leaves
alone. Add `protocol = tcp,udp` to the lines above.

**With `http.conf` and `server.conf`, or a longer ban of your own,** say so here. They ban
for an hour, and that is how long the jail remembers: the second ban would come too late.

```ini
[mir4ge]
enabled  = true
findtime = 6h
bantime  = 6h
```

**For a site in `detect`, only if you want fail2ban to do all the banning:** from then on
people are banned for real, although your server says `detect`.

```ini
[mir4ge]
enabled  = true
filter   = mir4ge[mode=detect]
bantime  = 10m
```

When the site goes to `block`, take the lines `filter` and `bantime` out again.

Then `fail2ban-client -t && systemctl restart fail2ban`. Off again: `enabled = false`,
or delete the file.

**Why does the first one leave `detect` alone?** It counts only requests for which
mir4ge itself began a ban: `trap` or `ban`, with `ban=new`. To leave out the lines with
`dry_` would not do. A signature or a User-Agent is `scored` in both modes, so such a line
does not say whether anybody meant to ban. `refused` is one request that was kept out, and
not whoever sent it: it may have been a link somebody else wrote. When a line does not say it clearly, nobody is banned.

**How long is long enough?** A ban of mir4ge has a fixed end. Traps during the ban do not
make it longer and are not counted, so the next one begins when the first is over, at the
earliest. `findtime` has to cover that, and the time you give them to come back:

| mir4ge bans for (`ban=`) | `findtime` | they have this long to come back | `bantime` |
|---|---|---|---|
| 10 minutes, `block.conf` | 1h, as it comes | 50 minutes | 1h |
| an hour, `http.conf` | 6h | 5 hours | 6h |

`nginx -T 2>/dev/null | grep '^mir4ge_zone'` shows yours. With `findtime` as long as the ban,
chance decides, and most who come back half a minute later are not counted. For a higher
`maxretry` add one more ban to `findtime` for each.

**Two bans can also come at once,** without anybody coming back:

- Sites with a zone each ban each on their own. A scanner that goes from one to the next
  is out of all of them within seconds.
- nginx was restarted, or the size of the zone changed. mir4ge has forgotten its bans then,
  and the next trap begins a new one. A plain reload keeps them.

The other way round, a restart of fail2ban forgets who was banned once; those it banned
itself stay banned.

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
less, never more. The price: a scanner that takes another address of its network each
time is only ever banned by mir4ge. Where that matters, use `block.conf`.

## A message for the rare ones

The jail `mir4ge-signal` is off. It bans nobody and sends a mail when somebody
used a secret from a decoy, or asked for the path only the decoy names, in `detect` too.
Put `enabled = true` and `destemail` under `[mir4ge-signal]` in `mir4ge.local`. The mail
says "has just been banned": those are fail2ban's words, this jail bans nobody. It is
a strong hint and no proof: whoever read the decoy can make others follow a link
with the secret in it.

The paths in your `robots.txt` (`trap:secret`) send no mail. Everybody can read them
there, so a hit does not show that somebody read a decoy.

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
fail2ban-client stop mir4ge             # an error when it was off
rm -f /etc/fail2ban/jail.d/mir4ge.conf /etc/fail2ban/jail.d/mir4ge.local /etc/fail2ban/filter.d/mir4ge.conf
systemctl restart fail2ban
```

## Tests

`make fail2ban` installs it as described here next to an nginx with mir4ge, in
Docker, and scans it from another container.
