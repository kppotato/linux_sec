package main

import (
	"os"

	"mtime.com/linux_Sentinel_Sec/cmd"
	"mtime.com/linux_Sentinel_Sec/internal/agent"
	"mtime.com/linux_Sentinel_Sec/internal/server"
)

func main() {
	args := os.Args[1:]
	if len(args) > 0 {
		switch args[0] {
		case "agent":
			os.Exit(agent.Execute(args[1:]))
		case "server":
			os.Exit(server.Execute(args[1:]))
		case "scan":
			os.Exit(cmd.Execute(args[1:]))
		}
	}
	os.Exit(cmd.Execute(args))
}
