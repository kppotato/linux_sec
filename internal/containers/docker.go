package containers

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/fsutil"
	"mtime.com/linux_Sentinel_Sec/internal/model"
)

// Docker Engine API 只读结构（仅取巡检所需字段）。
type dockerContainer struct {
	ID    string `json:"Id"`
	Name  string `json:"Name"`
	Image string `json:"Image"`
	State struct {
		Running   bool   `json:"Running"`
		StartedAt string `json:"StartedAt"`
	} `json:"State"`
	Config struct {
		Hostname string   `json:"Hostname"`
		User     string   `json:"User"`
		Image    string   `json:"Image"`
		Env      []string `json:"Env"`
	} `json:"Config"`
	HostConfig struct {
		Privileged  bool     `json:"Privileged"`
		NetworkMode string   `json:"NetworkMode"`
		PidMode     string   `json:"PidMode"`
		IpcMode     string   `json:"IpcMode"`
		Binds       []string `json:"Binds"`
		CapAdd      []string `json:"CapAdd"`
	} `json:"HostConfig"`
}

// inspectDocker 通过本机 unix socket 只读查询 Docker Engine API（GET），不修改任何容器。
// 仅在宿主机存在 /var/run/docker.sock 且 Agent 有权限时生效；失败静默回退到 /proc 发现。
func inspectDocker(root *fsutil.Root) ([]model.ContainerInfo, error) {
	sock := ""
	for _, p := range []string{"/var/run/docker.sock", "/run/docker.sock"} {
		if root.Exists(p) {
			sock = p
			break
		}
	}
	if sock == "" {
		return nil, fmt.Errorf("no docker socket")
	}
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", root.Path(sock))
			},
		},
	}
	defer client.CloseIdleConnections()

	// 整个 Docker API 探测（列表 + 逐个 inspect）共享一个总预算，
	// 避免 docker daemon 卡顿或容器数量多时逐个请求把采集周期拖长。
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var list []struct {
		ID string `json:"Id"`
	}
	if err := dockerGet(ctx, client, "/containers/json?all=1", &list); err != nil {
		return nil, err
	}
	if len(list) > 100 { // 上限保护
		list = list[:100]
	}
	var out []model.ContainerInfo
	for _, item := range list {
		if ctx.Err() != nil { // 总预算耗尽，保留已取到的部分
			break
		}
		var dc dockerContainer
		if err := dockerGet(ctx, client, "/containers/"+item.ID+"/json", &dc); err != nil {
			continue
		}
		ci := model.ContainerInfo{
			ID:          dc.ID,
			Runtime:     "docker",
			Name:        strings.TrimPrefix(dc.Name, "/"),
			Image:       dc.Config.Image,
			Running:     dc.State.Running,
			StartedAt:   dc.State.StartedAt,
			Source:      "docker-api",
			User:        dc.Config.User,
			Privileged:  dc.HostConfig.Privileged,
			HostNetwork: dc.HostConfig.NetworkMode == "host",
			HostPID:     strings.HasPrefix(dc.HostConfig.PidMode, "host"),
			HostIPC:     strings.HasPrefix(dc.HostConfig.IpcMode, "host"),
			Hostname:    dc.Config.Hostname,
		}
		if len(ci.ID) >= 12 {
			ci.ShortID = ci.ID[:12]
		}
		// 敏感环境变量名（不保存值）。
		seen := map[string]bool{}
		for _, kv := range dc.Config.Env {
			idx := strings.Index(kv, "=")
			if idx <= 0 {
				continue
			}
			key := kv[:idx]
			lower := strings.ToLower(key)
			for _, kw := range sensitiveEnvKeys {
				if strings.Contains(lower, kw) {
					if !seen[key] {
						seen[key] = true
						ci.EnvKeys = append(ci.EnvKeys, key)
					}
					break
				}
			}
		}
		sort.Strings(ci.EnvKeys)
		// Binds: "src:dst[:opts]"。
		for _, b := range dc.HostConfig.Binds {
			parts := strings.Split(b, ":")
			if len(parts) < 2 {
				continue
			}
			mi := model.MountInfo{Source: parts[0], Dest: parts[1]}
			if len(parts) >= 3 && strings.Contains(parts[2], "ro") {
				mi.ReadOnly = true
			}
			ci.Mounts = append(ci.Mounts, mi)
		}
		out = append(out, ci)
	}
	return out, nil
}

func dockerGet(ctx context.Context, client *http.Client, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+path, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("docker api %s -> %d", path, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	return json.Unmarshal(data, out)
}

// mergeDocker 用 Docker API 数据补齐/合并 /proc 发现的容器。
func mergeDocker(list []model.ContainerInfo, dockers []model.ContainerInfo) []model.ContainerInfo {
	byID := map[string]int{}
	for i := range list {
		byID[list[i].ID] = i
	}
	for _, d := range dockers {
		idx, ok := byID[d.ID]
		if !ok {
			list = append(list, d)
			byID[d.ID] = len(list) - 1
			continue
		}
		cur := &list[idx]
		if d.Name != "" {
			cur.Name = d.Name
		}
		if d.Image != "" {
			cur.Image = d.Image
		}
		if d.Hostname != "" {
			cur.Hostname = d.Hostname
		}
		if d.User != "" {
			cur.User = d.User
		}
		if d.StartedAt != "" {
			cur.StartedAt = d.StartedAt
		}
		if d.Privileged {
			cur.Privileged = true
		}
		cur.HostNetwork = cur.HostNetwork || d.HostNetwork
		cur.HostPID = cur.HostPID || d.HostPID
		cur.HostIPC = cur.HostIPC || d.HostIPC
		if len(d.EnvKeys) > 0 {
			cur.EnvKeys = d.EnvKeys
		}
		if len(d.Mounts) > 0 {
			// Docker API 的 Binds 更完整，合并去重。
			seen := map[string]bool{}
			for _, m := range cur.Mounts {
				seen[m.Dest] = true
			}
			for _, m := range d.Mounts {
				if !seen[m.Dest] {
					cur.Mounts = append(cur.Mounts, m)
				}
			}
		}
		cur.Source = "proc+docker-api"
		cur.Running = cur.Running || d.Running
	}
	return list
}

var _ = strconv.Itoa
