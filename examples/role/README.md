# Least-privilege role for VNetHawk

VNetHawk only reads. The built-in **Reader** role covers almost everything it needs, because Reader grants `*/read`. One call is a POST action rather than a read, so Reader doesn't include it:

| Call | Permission | In Reader? |
|---|---|---|
| Resource Graph queries | `*/read` on the resources | yes |
| VNet subnet usage | `Microsoft.Network/virtualNetworks/usages/read` | yes |
| Hub VNet connections | `Microsoft.Network/virtualHubs/hubVirtualNetworkConnections/read` | yes |
| Polling an async result | read on the `operationResults` URL | yes |
| **VPN gateway learned routes** | **`Microsoft.Network/vpnGateways/getLearnedRoutes/action`** | **no** |

`vnethawk-reader-plus.json` is a custom role holding just that one action. Assign it **alongside** Reader, not instead of it.

## Create and assign it

1. Replace `<your-management-group-id>` in the JSON with the scope you'll assign at. A subscription works too: `/subscriptions/<id>`.
2. Create the role definition. That needs an Owner or User Access Administrator at that scope.

   ```bash
   az role definition create --role-definition vnethawk-reader-plus.json
   ```

3. Assign both roles to whoever runs the scan (you, or later a managed identity):

   ```bash
   az role assignment create --assignee <user-or-principal> --role "Reader" --scope <scope>
   az role assignment create --assignee <user-or-principal> --role "VNetHawk Reader Plus" --scope <scope>
   ```

## Without it

The scan still works. Each VPN gateway gets a warning, and the report raises `VNH-COL-001`. Office ranges learned over BGP are missing, so space used by offices shows as free. If you have no vWAN VPN gateways, you don't need this role at all.
