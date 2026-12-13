from routeros_client import RouterOSClient

c = RouterOSClient()
res = c.system_resource()
print("Router:", res["board-name"], "- RouterOS", res["version"], "- uptime", res["uptime"])

print("\nInterfaces:")
for i in c.interfaces():
    print(f"  {i['name']:8} {i['type']:9} running={i.get('running')} disabled={i.get('disabled')}")

print("\nIP addresses:")
for a in c.addresses():
    print(f"  {a['address']:18} on {a['interface']}")

print("\nFirewall rules (in order):")
for n, r in enumerate(c.firewall_rules()):
    print(f"  {n}. {r['chain']:8} {r['action']:7} src={r.get('src-address', 'any')} "
          f"dst={r.get('dst-address', 'any')} packets={r.get('packets')} disabled={r.get('disabled')}")
