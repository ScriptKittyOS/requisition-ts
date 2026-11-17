# Provenance of this repository's first commit

This repository starts from one commit. Its files are, byte for byte, the tree of a reviewed commit of the
project's private repository `requisition-ts`, plus this file:

- private commit: `d9d975d8b38ce9b495a8b897af2c13006bfc2dfe`
- private tree: `2039550b1ec77de2f7c9a65e0a180cdc20a04804`
- exported: 2026-11-17T12:23:29Z

The private repository's history is not part of this repository. Removing this file from the first commit's tree
gives the private tree above exactly (`git write-tree` of the first commit's index without this file prints it).
