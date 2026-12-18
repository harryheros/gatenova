package gen

import (
	"encoding/json"

	"gatenova/internal/config"
)

// SSHConfPath is what novad ssh reads: the port and whether passwords are
// accepted. Accounts and keys are the web interface's, asked per login.
const SSHConfPath = RunDir + "/ssh.json"

// SSHConf is the content of SSHConfPath.
type SSHConf struct {
	Port     int  `json:"port"`
	KeysOnly bool `json:"keys_only"`
}

func renderSSH(c *config.Config) []File {
	s := c.Management.SSH
	if !s.Enabled {
		return nil
	}
	b, _ := json.MarshalIndent(SSHConf{Port: s.Port, KeysOnly: s.KeysOnly}, "", "  ")
	return []File{{Path: SSHConfPath, Content: string(b) + "\n", Mode: 0o600}}
}
