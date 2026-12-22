# Commercial licensing

GateNova is free software under the GNU Affero General Public License v3.0
(AGPL-3.0). That stays so: the community edition is the whole of GateNova,
with nothing held back.

## What you can do without paying

Anything the AGPL allows, which includes commercial use:

- run GateNova in your home, your company or your customers' networks,
  and charge for installing or managing it;
- sell hardware with GateNova on it, unmodified, keeping its license
  notices and giving buyers the way to get its source code;
- modify it, as long as everyone who receives your modified version, or
  uses it over a network, can get its source code under the AGPL.

A company that is happy with those terms never needs a commercial license
for GateNova. Paying is not about being a business; it is about wanting
other terms. The exceptions are data, not code: the lists behind country
blocking and behind the DNS filter's built-in lists (below).

## When a commercial license helps

A commercial license grants GateNova under terms other than the AGPL, for
example to:

- ship a modified GateNova on your hardware, under your brand, without
  publishing the changes;
- build GateNova, or parts of it, into a closed-source product or a
  managed service;
- satisfy a legal or procurement policy that does not accept the AGPL.

It can come with support: response times, help with deployment and large
fleets, longer support for a version, and features built for you.

The commercial license covers GateNova's own code. The Debian packages in
the disk image keep their own licenses whatever license you hold for
GateNova (docs/SOURCES.md).

## Country and DNS lists

Country blocking, and the countries the firewall log can show, use
IPNova's country lists, which the disk image carries. The DNS filter's
built-in lists, "Malware & phishing" and "Ads & trackers", are
ShieldNova's, downloaded when they are on. Neither is GateNova code: both
keep their own license, CC BY-NC-SA 4.0 (THIRD_PARTY_NOTICES.md), free for
personal and other non-commercial use.

All three are off until you turn them on. A company that turns on country
blocking, the log's countries or a built-in DNS list needs a commercial
license for that data, from the same contact below; a GateNova commercial
license includes one only where it says so. Everything else in GateNova
works without these lists, and the DNS filter also takes lists of your own
choosing.

## Contact

Use the form at https://novaod.com/licensing, or write to
licensing@novaod.com.

Please say what you plan to do with GateNova (product or service, roughly
how many devices), and which terms of the AGPL you would like to be without.

## Why this is possible

Commercial terms can only be offered for code the maintainer may license
that way. Contributions are therefore accepted under a contributor license
agreement (CLA.md) that allows it, while every contribution also stays in
the AGPL community edition. See CONTRIBUTING.md.
