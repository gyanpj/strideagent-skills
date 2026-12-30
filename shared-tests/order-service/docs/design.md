# Order service: design

## Components

The API gateway takes all web requests and forwards them to the order service. Orders are kept in one
database. A change is published as an event on a queue, and the shipping worker books the shipment with
the carrier. The agent tools server calls the order service for AI agents.

## Security

- The order service checks on every read and every change that the customer owns the order.
- All traffic between our services uses mutual TLS.
- Events carry only the order number, never personal data.
- The database is encrypted at rest.
- The agent tools act only for the customer who is logged in.
