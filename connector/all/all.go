// Package all registers every HTTP connector. The Netventory server and the
// agent import it so both offer exactly the same set of source kinds.
package all

import (
	_ "github.com/Horizon-Labs-hlabs/netventory/connector/checkmk"
	_ "github.com/Horizon-Labs-hlabs/netventory/connector/hetzner"
	_ "github.com/Horizon-Labs-hlabs/netventory/connector/pihole"
	_ "github.com/Horizon-Labs-hlabs/netventory/connector/proxmox"
	_ "github.com/Horizon-Labs-hlabs/netventory/connector/rancher"
	_ "github.com/Horizon-Labs-hlabs/netventory/connector/vcenter"
	_ "github.com/Horizon-Labs-hlabs/netventory/connector/wazuh"
)
