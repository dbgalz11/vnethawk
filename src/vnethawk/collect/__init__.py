"""
Discovery from Azure (phase 2). Read-only.

Resource Graph for VNets, subnets, peerings, hubs and VPN sites; ARM for hub VNet
connections, subnet usage and VPN gateway BGP learned routes. The token comes from
`az login` first; managed identity and service principal arrive with `serve`.
"""
