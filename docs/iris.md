# Export to DFIR-IRIS

Netventory can keep the **asset registry** of [DFIR-IRIS](https://dfir-iris.org/) (*Manage › Assets*) in step with its
inventory, so analysts see addresses, owners, criticality and open vulnerabilities of a system in the tool they work in.
Set it up under *Administration → DFIR-IRIS*.

DFIR-IRIS **3.0 or later** is required. Older versions have no asset registry. Nothing is written to cases or alerts.

## Set it up

1. In IRIS create a group with these permissions and nothing else:

   | Permission | Used for |
   |---|---|
   | `asset_manager_read`, `asset_manager_write` | read, add and update entries of the registry |
   | `vulnerabilities_read`, `vulnerabilities_create` | findings of an entry, missing CVEs in the catalogue |
   | `customers_read` | list of customers in the settings (without it, enter the ID by hand) |

2. Create a user in this group, give it access to the customer the assets belong to, and create an API key for it.
3. In Netventory enter the address and the key and save. Customers and asset types are then read from IRIS.
4. Choose the customer and the *asset type for everything else*, look at the **preview**, and run the export once. Then
   switch on the schedule.

Set `NV_BASE_URL`, otherwise the entries carry no link back to Netventory. The server connects to IRIS itself. Allow
this connection if your network restricts outgoing traffic.

## What is sent

| IRIS | Netventory |
|---|---|
| Name | name; a second asset with the same name and type gets a suffix such as `web01 (nv-1a2b3c4d)` |
| Type | by kind of device and operating system, adjustable per type, see below |
| IP | all addresses, the primary one first (at most 64) |
| Domain | FQDN, otherwise the first DNS name |
| Owner, location, criticality, tags | owner, site with its parents, criticality, tags |
| Environment | *prod…*, *stag…*, *dev…*, *test…*, *dr*; anything else stays in the description |
| Description | a marked block with operating system, hardware, serial number, DNS names, number of open vulnerabilities and the link |
| Active | no for retired and deleted assets and those the filters no longer cover |
| Vulnerabilities | from severity *high*, the 100 most severe per asset (both adjustable), with component, installed and fixed version |

IRIS ships no type for storage, printers, access points, clusters or applications. They get the *type for everything
else*. An IRIS administrator can add types, which can then be assigned one by one.

## Rules

- **Nothing is deleted in IRIS.** Entries become inactive.
- **Values changed in IRIS stay.** Netventory remembers what it sent. It writes a field only if IRIS still has that
  value or none. To hand a field back to Netventory, empty it in IRIS. Tags and addresses are merged one by one, and in
  the description only the lines between the two Netventory markers are replaced. The compromise status is never touched.
- **Only changes are sent.** A run without changes writes nothing and leaves no trace in the history of IRIS.
- **Existing entries are taken over** if the name (and, if several match, the type) is the same. Their values stay,
  empty fields are filled.
- IRIS cannot change the type of an entry. If it changes in Netventory, a new entry is made and the old one becomes
  inactive, with its history and findings.
- A finding becomes *patched* when every source that reported the vulnerability still sees the asset but no longer
  reports it. Accepted vulnerabilities become *risk accepted* with the reason. A status set by an analyst stays.
  Findings of inactive entries are left as they are.
- After a change of address or customer the entries are found again by name. Entries of the former customer stay as
  they are.

## When something fails

An error with one asset does not stop the run. It is listed under *Recent runs* and tried again the next time. A refused
key, a missing permission or five failures of the server in a row end the run. Requests are paced (at most 20 per second)
and repeated with growing pauses after HTTP 429 and 5xx.

| Message | Meaning |
|---|---|
| HTTP 401 | The key is wrong, revoked or its user is disabled. |
| HTTP 403 | The user lacks one of the permissions above. |
| redirect | The address is not that of IRIS itself, for example a sign-in page in front of it. |
| no IRIS 3 API at this address | The server is older than 3.0, or a proxy does not pass on `/api/v2`. |

## Security

- The API key is encrypted like all credentials and never returned. Changing the address, switching TLS verification off
  or another CA requires entering it again. Redirects are not followed.
- Only signed-in admins can change the settings, not API tokens. Changes and manual runs are in the audit log.
- Names, titles and other texts come from your data sources and may be hostile. Control and invisible characters are
  removed, angle brackets replaced, and Markdown links and foreign addresses in free text are made inert.
- The export copies your inventory, including open vulnerabilities, to IRIS. Everybody who may read the registry of that
  customer can see it.

## API

`GET /api/iris-export` returns settings and recent runs (admin), `POST /api/iris-export/run` starts a run (admin, also
with an API token). `PUT` and `DELETE /api/iris-export` and `POST /api/iris-export/test` and `/preview` need a signed-in
admin.
