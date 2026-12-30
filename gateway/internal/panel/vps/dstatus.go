package vps

import (
	"encoding/json"
	"errors"
	"math"
	"regexp"
	"strings"
	"time"

	"policygate/gateway/internal/panel/api"
)

// DStatus meters the NIC of any host running its agent and exposes per-node
// cycle traffic quotas on its public /api/allnode_status endpoint.
const dstatusProvider = "dstatus"

var dstatusID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

func dstatusFault(status int) error {
	switch status {
	case 401:
		return errors.New("DStatus：面板已开启口令保护，公开接口无法匿名访问")
	case 403:
		return errors.New("DStatus：面板已设为严格私有或无访问权限")
	default:
		return nil
	}
}

func dstatus(data []byte, m M) (M, error) {
	return dstatusAt(data, m, time.Now())
}

func dstatusAt(data []byte, m M, now time.Time) (M, error) {
	var v M
	if json.Unmarshal(data, &v) != nil || v == nil {
		return nil, errors.New("DStatus 返回数据格式异常")
	}
	nodes := api.Obj(v["data"])
	if v["success"] != true || nodes == nil {
		return nil, errors.New("DStatus 返回数据格式异常")
	}
	node := api.Obj(nodes[api.S(m, "veid")])
	if node == nil {
		return nil, errors.New("DStatus 中未找到该节点，请确认节点 ID 且已在面板设为公开")
	}
	ts := api.Obj(node["traffic_stats"])
	if ts == nil {
		return nil, errors.New("DStatus 节点缺少流量统计数据")
	}
	// Never let missing or failed readings look like a billing reset.
	if state := api.S(ts, "readState"); state != "" && state != "ok" {
		return nil, errors.New("DStatus 节点暂无有效流量数据")
	}
	if ts["unlimited"] == true {
		return nil, errors.New("DStatus 节点未设置周期流量上限，请先在账单与流量中配置")
	}
	limit, ok := ts["limit"].(float64)
	if !ok || math.IsNaN(limit) || math.IsInf(limit, 0) || limit < 0 || limit >= math.MaxInt64 {
		return nil, errors.New("DStatus 节点流量额度数据无效")
	}
	if limit < 1 {
		return nil, errors.New("DStatus 节点未设置周期流量上限，请先在账单与流量中配置")
	}
	used, ok := ts["used"].(float64)
	if !ok || math.IsNaN(used) || math.IsInf(used, 0) || used < 0 || used >= math.MaxInt64 {
		return nil, errors.New("DStatus 节点流量用量数据无效")
	}
	u := usage(dstatusProvider, int64(limit), int64(used))
	u["hostname"] = clean(m, api.S(node, "name"))
	if loc := api.Obj(api.Obj(node["data"])["location"]); loc != nil {
		if code := api.S(loc, "code"); code != "" && !strings.EqualFold(code, "UNKNOWN") {
			u["location"] = clean(m, code)
		}
	}
	if rawReset, ok := ts["next_reset"].(float64); ok && !math.IsNaN(rawReset) && !math.IsInf(rawReset, 0) && rawReset > 0 && rawReset < math.MaxInt64 {
		reset := time.Unix(int64(rawReset), 0)
		u["next_reset_ts"] = reset.Unix()
		u["next_reset_iso"] = reset.UTC().Format("2006-01-02T15:04:05-07:00")
		u["days_until_reset"] = max(0, int(math.Ceil(reset.Sub(now).Hours()/24)))
	}
	return u, nil
}
