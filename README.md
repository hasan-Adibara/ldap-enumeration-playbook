# LDAP enumeration: read the directory like a design review

Almost every escalation path you will later walk is already written down somewhere in the directory. That is the thesis, and it took me years to stop treating LDAP testing as a query exercise and start treating it as reading. The findings are almost never "a bug in LDAP." They are "a flaw in how an application or the domain trusts the directory's answers." After twelve years of testing Windows-heavy estates -- telcos, manufacturers, the usual AD-everywhere environment -- my working position is that LDAP enumeration is a reading skill, not a technique. The job is to read it before the adversary does, because the directory is designed to be readable by every authenticated principal -- and every phished workstation user is an authenticated principal.

The framework that organizes how I read it is the privilege budget. Every query you run costs you: noise on the DC, artifacts in logs, and -- the part people forget -- interpretation budget. An enumeration pass that returns 40,000 raw objects costs more analyst hours than it earns findings. An enumeration pass that returns six well-chosen attribute sets earns a domain map plus an escalation plan. Enumeration is not free reading; it is spending a budget, and the playbook below is the spending order.

## The filter is the injection point, and it fails quieter than SQL

LDAP injection differs from SQLi in one structural way that changes the whole test approach: LDAP filters (RFC 4515) are prefix-structured boolean expressions, and many server implementations tolerate or silently truncate malformed portions rather than erroring loudly. Build the app's filter as `(&(objectClass=user)(uid=<input>)(userPassword=<hash>))` and inject `*)(&` -- you get `(&(objectClass=user)(uid=*)(&)(userPassword=...))`, which on directory stacks that tolerate the unbalanced node validates on the first condition alone: authentication bypass. My input set is the RFC 4515 metacharacter catalog -- `* ( ) \ NUL` plus the boolean operators -- followed by boolean-oracle probing: a filter returning different result sets for `*)(uid=*))` versus a deliberately false completion is an oracle, and an oracle gives character-by-character blind extraction exactly like blind SQLi. The discipline that keeps this honest: confirm the oracle with paired true/false inputs before extracting anything, because directory servers also legitimately differentiate "no such object" (LDAP result code 32) from "unwillingToPerform" (53) and "invalidCredentials" (49), and mistaking error differentiation for injection is the false positive I have cleaned up after more than once in other testers' reports.

The arithmetic on blind extraction is worth stating because it decides whether the bug is reportable. Character-by-character extraction at, say, 26 plus digits plus specials (roughly 70 candidates) against a 20-character secret needs up to 1,400 requests in the worst case, 700 on average, and a directory server that answers in 30 ms gives you about 42 seconds of raw query time -- trivially fast technically, and trivially loud in the 1644 event log. At 500 ms response times it is six minutes and a slow-bleed pattern any SOC with rate awareness will catch. The math does not change the exploitability; it changes what your client-facing PoC should look like: three extracted characters plus a complete demonstrated oracle, not a full dump.

```
# blind oracle against an app-built filter, one char per request
')(cn=a*))(objectClass=*))(&   -> distinct response = 'a' prefix true
')(cn=b*))(objectClass=*))(&   -> no differential = try next
# server-side equivalent against the directory itself:
ldapsearch -x -H ldap://dc01.corp.local -D 'corp\jdoe' -w 'Pass' \
  -b 'DC=corp,DC=local' '(servicePrincipalName=*)' sAMAccountName memberOf
```

## The operator decision path

The first fork happens at bind time. The tempting option is to bind with whatever credential you already have -- often a mid-privilege test account from an earlier phase. Wrong turn, and the reason is not opsec fashion: a mid-privilege account that happens to hold unexpected rights (a legacy service group membership) makes every subsequent enumeration result ambiguous. You cannot tell later whether a finding was reachable from "a user" or reachable from "your oddly privileged test account." The right move is a fresh, deliberately boring reader account created for the engagement, so the whole report inherits a clean privilege baseline.

The second fork comes after the first sweep returns nothing juicy. The tempting option is to widen the sweep -- more attributes, deeper subtrees, the global catalog port. Wrong turn twice over: wider sweeps multiply DC load and 1644 noise without adding signal, and the interesting objects in every AD I have audited are concentrated in a handful of attribute families (SPNs, UAC flags, delegation attributes, ACEs). The right move is not wider but repeated -- run the identical narrow sweep on day three and diff. The sweep is inventory; the diff is the method. I have never found a delegation misconfiguration on a first sweep that I did not also find on a diff, and I have found several on diffs that the first sweep missed because the misconfiguration was created during the engagement window.

The third fork: when the ACL dump shows an escalation edge, do you walk it now or document it? The tempting option is to walk it immediately because a demonstrated path survives triage better. Wrong turn if the walk requires kerberoasting a Tier-0 service account on production DCs mid-week -- that is the loudest action in the whole playbook (batch 4769 events in the DC logs) and it converts your quiet assessment into a security incident. The right move is to document the edge with the exact ACE and the standard walkthrough reference, and walk it only against a deliberately staged target or with explicit client timing.

## Enumeration is a design document, not a data dump

Anonymous or low-privilege binds against AD return an environment map most organizations do not realize they publish. The attributes I pull first, and why: the rootDSE (`dn:` empty base, filter `(objectClass=*)`) -- naming contexts, defaultNamingContext, the domain's DNS name, highestCommittedUSN, which advertises the schema before you touch it. `servicePrincipalName` across the domain context -- the SPN inventory is the Kerberoast target list, generated by one query. `userAccountControl` bitmasks: 512 (enabled), 514 (disabled), 65536 (never expires), 4194304 (no pre-auth required -- AS-REP roastable), 524288 (trusted for delegation). `memberOf`/`member` -- the privilege map itself. Custom `objectClass` definitions in the schema -- what the organization built, and therefore where homegrown trust assumptions live. Is any of this a misconfiguration? No. It is the intended design colliding with the fact that the directory's read access IS the domain's user base. So my report never says "LDAP permits enumeration"; it says which specific attribute set -- SPNs of privileged service accounts, stale-but-enabled accounts, delegation flags -- should not be reachable at the privilege tier a phished user actually starts from.

## The AD specifics that pay: delegation, ACLs, and the diff

Against AD, the enumeration that matters clusters in three areas. Delegation: `msDS-AllowedToActOnBehalfOfOtherIdentity` (resource-based), `msDS-AllowedToDelegateTo` (classic constrained), and the UAC 524288 flag form a delegation map, and delegation maps are escalation routes by definition. ACLs: `nTSecurityDescriptor`, queryable with an `LDAP_SERVER_SD_FLAGS_OID`-controlled search and readable with BloodHound's collector, answers who holds GenericAll, GenericWrite, WriteDacl, WriteOwner, or AllExtendedRights over whom -- those ACEs are where domain escalation plans are written. ADCS objects under `CN=Configuration` (templates, CAs, the `ENROLLEE_SUPPLIES_SUBJECT` flag that defines ESC1-class abuse). Then the diff step described above. My best delegation and ADCS findings came not on the first sweep but on the diff.

| Attribute / filter | What it reveals | Attack it enables | Noise level |
|---|---|---|---|
| `(servicePrincipalName=*)` | SPN inventory | Kerberoast target list | low |
| UAC bit 4194304 | no-pre-auth accounts | AS-REP roasting | low |
| `msDS-AllowedToActOnBehalfOfOtherIdentity` | RBCD grants | impersonation via S4U2Self | very low |
| `nTSecurityDescriptor` ACEs | ACL graph | GenericWrite/AllExtendedRights paths | medium |
| `(adminCount=1)` | protected-group alumni | stale privilege detection | low |
| schema custom objectClasses | homegrown apps | trust-assumption mapping | high |

The noise column deserves a second read. The quietest queries are the most valuable precisely because they answer with attributes, not volume -- one SPN filter returns the roastable list in a single paged search, whereas walking every group's `member` attribute against a 40,000-user domain produces tens of thousands of entries and, on a default 1000-value `MaxValCount`, at least forty paged round trips that any directory monitor will notice as a shape.

## Opsec and cost accounting

Bind with a dedicated low-privilege read account, never your engagement admin credential -- domain controllers log every bind (Event 2889 for cleartext/unauthenticated binds; 4624 type 3 for the underlying logon), and a clean trail matters when the client's SOC reviews the same week. The loudest step in the entire playbook is not enumeration at all -- it is the credential attacks that feed it: kerberoasting writes a 4769 burst for every SPN requested, and AS-REP roasting shows as 4768 failures with pre-auth disabled accounts. Enumeration itself, done right, is nearly free: paged searches from one account, sequential, sub-second each. What breaks that quiet is parallelism. A threaded collector at 20 connections turns one polite reader into a bind storm, and the recovery conversation with the client's SOC costs more than the time you saved. My cost rule: one reader account, one connection at a time, queries spaced naturally, and a written note in the engagement log of every query family run, so when the client asks "were these 1644 events yours" the answer is a list rather than an apology.

## Failure modes and how they lie to you

The first failure is the empty rootDSE. Your ldapsearch against port 389 returns nothing and you conclude the directory is locked down. Wrong recovery is escalating ports or privileges immediately. Right recovery is checking whether you hit the GC port 3268 by accident or whether an LAPS-style attribute partitioning is in play -- and checking that your filter actually matched, because `(objectClass=*)` against some hardened stacks needs the explicit rootDSE base of empty string, not the default base you assumed. I have watched an operator spend an afternoon convinced of "hardened AD" over a base-DN typo.

The second failure is the false oracle. Your paired inputs return different responses and injection seems confirmed -- but the differential is the server's own error differentiation (code 32 for nonexistent object versus code 53), not filter evaluation. How you notice: the "true" input returns result code 0 with zero entries while the "false" input returns an error code. Wrong recovery is starting the 700-request extraction loop, which produces a beautiful garbage string and an embarrassing report retraction. Right recovery is testing whether the differential survives a third paired input that differs only inside the injection position; a genuine oracle is position-sensitive, error differentiation is not.

The third failure is the paging cliff. Your collector pulls 30,000 users, crashes at an inconsistent count, and re-runs -- producing three full sweeps in an hour that read as an anomaly to the client's monitoring. How you notice: result counts that change between runs and USN timestamps scattered mid-dump. Right recovery is respecting the paged-search control (protocol-side `LDAP_PAGED_RESULT_OID`, 1000 per page), checkpointing, and never re-running a failed dump without diffing what you already hold.

## Hardening that actually changes the math

The enforcement side is configuration you can verify in one command, which is why I hand clients the check rather than the policy citation:

```
# verify LDAP signing/channel binding enforcement on a DC
reg query "HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters" /v LDAPServerIntegrity
# 2 = negotiate, 1 = none -- anything below the enforced value is the finding
```

The defenses that matter, in application order: enforce LDAP signing and channel binding on domain controllers (the `LDAPServerIntegrity` policy and the channel-binding token check) -- this kills NTLM relay into the directory, which is the escalation path coercion-class attacks like PetitPotam rely on. Tier the bind identities so the directory-reader service account an application uses is not a human's credential and vice versa; the recurring telco pattern is an OSS integrator holding a service credential with domain-wide read and a human's habit of reusing it. Prune at the attribute level where the platform allows it (confidentiality bit flag `0x80` on `searchFlags` makes an attribute invisible to non-elevated readers -- the correct treatment for anything delegation-adjacent). What does not matter: blocking 389 while leaving 3268 (global catalog) open, or celebrating "no anonymous binds" while every authenticated user is a directory reader by design. The honest client framing: the directory is a read-mostly, widely-replicated database whose readers are the domain's own users -- the security question is never "can they read it" but "what does reading enable, and is that still true after one phishing click."

## Defender section -- what the directory logs when it is being read

What remains observable when enumeration succeeds: Windows Security events 1644 (expensive/inefficient LDAP searches -- enable the throttling, then raise it to full logging during assessments and watch the SPN and wildcard queries arrive in your own test window), 2889 (bind types), and 4662 (object operation) filtered on sensitive attributes and privilege-group modifications. The structural detections: alert on `userAccountControl` transitions to 4194304 or 524288 (Event 5136 directory-change events on those attributes), on new SPNs added to existing accounts (4769 volume shifts follow within days), and on honey principals -- fake accounts with tempting SPNs and zero legitimate logons, where any 4769 is pure signal. The asymmetry that defines the class: enumeration is silent by design, but configuration is state, and state can be diffed -- a scheduled export of delegation attributes, UAC flags, and privileged-group memberships, diffed daily, turns "the directory remembers everything" from an attacker's advantage into a defender's tripwire.

The directory is the one system in the estate that tells the truth about the domain's design -- enumerate it like a design review, because every path you will later walk is already written down in its attributes.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
