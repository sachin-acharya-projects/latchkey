# 10: Dashboard UX (built-in)

## Information architecture
```
Home · People (Users | Groups) · Apps · Access · Templates · Activity · Settings
                                                      user menu → My account (self-service)
```
- At most 7 top-level items. Each page has one primary action button, top right.
- Detail pages use tabs. Each tab is short, and anything longer is split into another tab.
- "Advanced" sections are collapsed by default.
- A command palette (`⌘K`) offers search across everything plus the quick actions.
- Light and dark themes. Mobile-friendly: the matrix becomes a list grouped by app.

## Key screens (wireframes)

### Home
```
┌ Latchkey ─────────────────────────────────────────────────────────────┐
│ Good evening, sachin                                    [+ Gate a service]│
│ ┌ Needs attention ───────────┐ ┌ At a glance ─────────────────────────┐ │
│ │ ⚠ 2 apps have no access    │ │ 6 users · 4 groups · 14 apps         │ │
│ │ ⚠ SCIM: gitea 1 error      │ │ 3 active sessions · 0 locked users   │ │
│ │ ℹ Key rotation in 3 days   │ └──────────────────────────────────────┘ │
│ └────────────────────────────┘ ┌ Recent activity ─────────────────────┐ │
│                                │ alice signed in to jellyfin · 2m     │ │
│                                │ you granted guests → melora · 1h     │ │
└────────────────────────────────┴──────────────────────────────────────┴─┘
```

### Access matrix (core screen)
```
Access                         View: [Groups ▾]  Filter apps: [Media ▾]  [Explain…]
           │ Jellyfin │ Grafana │ Gitea  │ Melora │ Portainer │
───────────┼──────────┼─────────┼────────┼────────┼───────────┤
admins     │ admin    │ admin   │ admin  │ admin  │ admin     │
family     │ viewer   │   ·     │   ·    │ user   │   ·       │
guests 🕒  │ viewer🔒 │   ·     │   ·    │ user🔒 │   ·       │   🔒 = conditions, 🕒 = expiring
```
- Clicking a cell opens a small popover with role chips, "Add conditions", "Deny" and Remove. Before saving, the change is previewed: "+3 users gain viewer".
- Toggling to the Users view shows **effective** access, with the source marked "via family".
- Policies that are not simple appear as a `custom` chip, which links to Policy mode.

### Add-app wizard (3 steps)
```
1 Pick blueprint   →   2 Basics                  →   3 Who & finish
[search…]               Domain: jellyfin.home…        Access: [family ▾][admins: admin]
Jellyfin  Grafana       Login method: (•)LDAP ( )OIDC  Conditions: [ ] tailnet only
Gitea     Generic…      ▸ Advanced (collapsed)          [Create]
                                                       → Setup page: copy-paste snippet + "Test login"
```

### App detail
The tabs are:
- **Overview:** status, hosts, recent sign-ins, a "Test as user…" check.
- **Access:** grants for this App plus its access rules (zones, MFA).
- **Login methods:** one card per protocol with an on/off toggle and its setup snippet.
- **Roles:** the App Roles and their mappings.
- **Identities:** the per-app usernames table, with search and overrides.
- **Provisioning:** SCIM.
- **Advanced:** the raw policy view, danger zone and delete.

### User detail
Tabs: Profile · Groups · Apps (effective access with explain links) · Identities · Security (factors, sessions, reset link) · Activity.

### Explain
```
Can [alice ▾] access [Jellyfin ▾]?   Context: zone [internet ▾]  MFA [no ▾]   [Check]
✖ No. Jellyfin only allows LAN and tailnet (rule "zone-lock").
   Alice would be allowed as viewer via group family if she connected from the tailnet.
   ▸ Show full trace
```

### Policy mode (advanced)
A YAML/JSON editor with schema autocomplete, validation and the simulator panel. It is reached from Settings → Advanced, or from any "custom" chip.

## Self-service (My account)
Profile · Sign-in methods (passkeys, TOTP, password, app passwords, recovery codes) · Sessions & devices · My apps (launcher with per-app usernames and rename) · Activity.

## Frontend tech
- **Stack:** SvelteKit with the static adapter, TypeScript, the generated OpenAPI client, TanStack Query (the Svelte version), and a small design system built on Tailwind with headless components (Bits UI/Melt).
- **Budget:** the initial JS bundle of the dashboard is 150 KB gzip or less, and of the login app 50 KB or less.
- **Accessibility:** WCAG 2.2 AA, full keyboard navigation, focus management in wizards.
- **i18n:** the infrastructure is present from day 1, with English only at first.
