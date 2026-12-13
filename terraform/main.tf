terraform {
  required_providers {
    routeros = {
      source = "terraform-routeros/routeros"
    }
  }
}

provider "routeros" {
  hosturl  = "http://192.168.56.10"
  username = var.router_user
  password = var.router_password
}

# The correct policy: Guest must never reach Finance.
resource "routeros_ip_firewall_filter" "forward_guest_finance" {
  chain       = "forward"
  action      = "drop"
  src_address = "192.168.20.0/24"
  dst_address = "192.168.30.0/24"
  comment     = "NetDoctor: Guest must not reach Finance"
}
