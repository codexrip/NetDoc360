variable "router_user" {
  type = string
}

variable "router_password" {
  type      = string
  sensitive = true
}
