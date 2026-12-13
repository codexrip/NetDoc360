# Extra policies managed from the NetDoctor "Policies" page.
# The app writes policies.auto.tfvars.json; with no file the map is empty and nothing changes.
variable "policies" {
  description = "Firewall drop policies added or removed by the administrator."
  type = map(object({
    chain       = string
    action      = string
    src_address = string
    dst_address = string
    protocol    = string
    dst_port    = string
    comment     = string
  }))
  default = {}
}

resource "routeros_ip_firewall_filter" "policy" {
  for_each    = var.policies
  chain       = each.value.chain
  action      = each.value.action
  src_address = each.value.src_address
  dst_address = each.value.dst_address != "" ? each.value.dst_address : null
  protocol    = each.value.protocol != "" ? each.value.protocol : null
  dst_port    = each.value.dst_port != "" ? each.value.dst_port : null
  comment     = each.value.comment
}
