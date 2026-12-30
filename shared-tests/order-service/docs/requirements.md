# Order service: requirements

The order service lets customers of a small online shop see their orders, search them, and change the
delivery address. An order holds the customer's name, delivery address, and the items bought.

## Users

- Customers use the web shop. It calls the public API with a signed login token.
- Support staff look up the orders of a customer who asks for help.
- A customer can let their own AI agent read orders and change the address, through our agent tools.

## Out of scope

Payment is handled by the shop, not by the order service.
