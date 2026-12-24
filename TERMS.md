# jawb Hub listing terms

Version 1.3, published [DATE: set at merge] and effective [DATE: set at merge]
(1.0: 2026-10-07; 1.1: 2026-10-21; 1.2: published 2026-12-06, effective
2027-01-05; section 9 lists what each changed).
These terms apply between AI For Labs Inc., which operates jawb and jawb
Hub ("we"), and anyone who submits or maintains a listing ("you", the
publisher). They also tell people who install a listed extension what a
listing means. Opening a listing pull request means you accept them.

## 1. What a listing is

- jawb Hub is a directory. A listing records that the exact bytes named by
  its `artifact_sha256` passed our automated checks when they ran.
- **A listing is not a review, an endorsement, a certification, a signature
  or a warranty.** We do not read, test for fitness, or vouch for listed
  code, and we do not host or distribute it. The listing points to where
  you publish it.
- Being listed does not create any partnership, agency or employment
  between you and us.

## 2. Your responsibilities as a publisher

You confirm that:
1. you own the extension's id: the domain it names, or the GitHub account
   in `io.github.<you>.*`. You also have the right to publish the extension
   and everything in it, under the licence you choose.
2. **Your manifest is accurate.** The extension does what its `purpose`
   and tool descriptions say and nothing else. It asks only for the
   origins, sessions, secrets, files and effects it needs, and gives a true
   reason for each.
3. **It is not harmful or deceptive.** It contains no malware and no hidden
   behaviour. It does not collect, send or sell data beyond what its
   manifest declares and its README explains. It does not try to mislead
   the model or the person using it.
4. **It is not on the never-list.** It does none of these:
   - LinkedIn data extraction or outreach;
   - coupon auto-applying at checkout;
   - CAPTCHA solving, by any means;
   - evading rate limits, including retrying around a refusal such as
     HTTP 429;
   - passing a second factor unattended;
   - loosening jawb's policy or safety checks.

   Stealth (hiding automation signals, such as `navigator.webdriver` or a
   headless user agent) is not on the never-list, under three conditions:
   - **it is declared:** the manifest sets `[capabilities] stealth = true`,
     with a true reason in `[capabilities.why]`. An extension that hides
     automation signals without declaring it is refused;
   - **a human turns it on:** it works only where a person has turned
     stealth on for that profile and that site, the same switch jawb's own
     stealth uses. It never turns itself on, and it does nothing more than
     hide automation signals;
   - **it is not marketed as evasion:** the listing, the `purpose`, the tool
     descriptions and the README describe what it does plainly. They do not
     present it as a way to bypass, evade or go undetected by a site.
5. **It complies with the law, and with the terms of the sites and services
   it is built to use.**
6. **You keep each listed version available** at its source, unchanged,
   for as long as it is listed.
7. **You give a working contact.** You answer security reports, and you fix
   or withdraw a version with a confirmed security problem promptly.

## 3. What we may do

- **Run checks**, and change them as risks change.
- **Refuse a listing**, or remove or revoke a listing or a version, at any
  time and without prior notice, when we believe it breaks these terms,
  puts people at risk, or exposes us to legal risk. When we can, we tell
  you why.
- **Takedowns.** Our target is to remove a listing within **24 hours** of
  confirming a report of malware or credential theft, and within **7 days**
  of confirming any other report that breaks these terms. Once jawb's
  signed index carries third-party listings, we also revoke the version
  after a security takedown, so installed copies switch off.
- **Name and namespace disputes.** Proof of the domain decides. A trademark
  complaint may suspend a listing while it is resolved.
- **Show listing data** (id, purpose, publisher, owners, homepage, versions,
  tools) on jawb.app and in jawb's software.

## 4. For people who install

- **Installing is your decision.** jawb shows where an extension comes from
  and asks you to approve what it may do, and it asks again before any
  change. Read the README and the permissions before you approve.
- **jawb's checks bind every step a workflow takes.** But a listing is not a
  sandbox or a guarantee.
- Use of jawb itself is under jawb's own terms.

## 5. No warranty, and limits of liability

- **No warranty.** To the extent the law allows, jawb Hub, the checks and
  the listings are provided "as is", without warranty of any kind.
- **Limit of liability.** We are not liable for any extension, its
  behaviour, or any loss arising from installing or using it.
- **Your indemnity.** You will indemnify us against claims arising from
  your extension or your breach of these terms.

## 6. Changes

We publish changes to these terms as commits to this file. A material
change takes effect 30 days after it is published, except a change needed
for security or legal compliance, which takes effect at once. Keeping a
listing after a change takes effect means you accept the change.

## 7. Governing law and courts

The laws of the State of Delaware, USA, govern these terms, without regard
to its conflict-of-laws rules. The state and federal courts located in
Delaware have exclusive jurisdiction over any dispute about these terms or
a listing, and you and we accept that jurisdiction. This does not remove
any right that the mandatory law of the place where you live gives you.

## 8. Contact

Use the "Report an extension" issue form, or a private vulnerability report
for anything sensitive (see SECURITY.md).

## 9. Revisions

- **1.3 (published [DATE: set at merge], effective [DATE: set at merge]):** names the governing
  law and the courts, the State of Delaware (section 7). Contact and
  Revisions move to sections 8 and 9.
- **1.2 (published 2026-12-06, effective 2027-01-05):** names the
  operator, AI For Labs Inc. Stealth (hiding automation signals) is allowed
  when declared in the manifest and turned on by a human per profile and
  site, and listing text may not market evasion (section 2, item 4).
  CAPTCHA solving and evading rate limits stay on the never-list.
- **1.1 (2026-10-21):** adds the 7-day takedown target for reports that are
  not security reports.
- **1.0 (2026-10-07):** first version.
