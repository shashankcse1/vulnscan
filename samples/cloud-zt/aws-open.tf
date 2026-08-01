# Intentional misconfigurations for CLOUD_ZT IaC detection demos.

resource "aws_security_group" "open_admin" {
  name = "open-admin"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_api_gateway_method" "unprotected_post" {
  rest_api_id   = "demo"
  resource_id   = "demo"
  http_method   = "POST"
  authorization = "NONE"
}

resource "aws_lb" "public" {
  name               = "public-alb"
  load_balancer_type = "application"
  internal           = false
}

data "aws_iam_policy_document" "too_broad" {
  statement {
    effect    = "Allow"
    actions   = ["*"]
    resources = ["*"]
  }
}
