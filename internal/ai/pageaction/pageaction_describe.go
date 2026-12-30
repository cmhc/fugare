package pageaction

import (
	"fmt"
	"sort"
	"strings"

	"github.com/fugare/fugare/internal/protocol"
)

func describePageActionNavigate(params navigateParams) string {
	desc := "跳转到“" + pageLabel(params.Page) + "”页面"
	if params.ItemID != "" {
		desc += "并打开服务器 " + params.ItemID + " 的详情"
	}
	if len(params.Query) > 0 {
		desc += "（筛选：" + formatPageActionFields(params.Query) + "）"
	}
	return desc
}

func describePageActionSetFilter(pageKey string, fields map[string]string) string {
	prefix := "设置筛选条件："
	if pageKey != "" && IsValidPageKey(pageKey) {
		prefix = "在“" + pageLabel(pageKey) + "”页面设置筛选条件："
	}
	return prefix + formatPageActionFields(fields)
}

func describePageActionPrefillBan(params prefillBanParams) string {
	scopeLabel := "本机"
	if params.Scope == protocol.ScopeGlobal {
		scopeLabel = "全局"
	}
	desc := "预填手动封禁表单：IP " + params.IP + "，作用域 " + scopeLabel
	if params.ServerID != "" {
		desc += "，目标服务器 " + params.ServerID
	}
	desc += fmt.Sprintf("，时长 %d 秒，原因 %s", params.DurationSeconds, params.Reason)
	desc += "（仅填充表单，需管理员核对后手动提交）"
	return desc
}

func describePageActionOpenRuleEditor(params openRuleEditorParams) string {
	if params.Mode == "edit" {
		return "打开规则 " + params.RuleID + " 的编辑表单"
	}
	return "打开新建规则编辑器"
}

func describePageActionPrefillRule(params prefillRuleParams) string {
	scopeLabel := "本机"
	if params.Scope == protocol.ScopeGlobal {
		scopeLabel = "全局"
	}
	desc := fmt.Sprintf(
		"预填规则表单：名称 %s，parser %s，作用域 %s，阈值 %d 次 / %d 秒，封禁 %d 秒",
		params.Name,
		params.Parser,
		scopeLabel,
		params.Threshold,
		params.WindowSeconds,
		params.BanSeconds,
	)
	if params.RuleID != "" {
		desc = "预填规则 " + params.RuleID + " 的编辑表单：" + strings.TrimPrefix(desc, "预填规则表单：")
	}
	desc += "（仅填充表单，需管理员核对后手动提交）"
	return desc
}

func describePageActionPrefillLLM(params prefillLLMParams) string {
	desc := fmt.Sprintf(
		"预填 LLM 配置表单：服务商 %s，Model %s，超时 %d 秒",
		params.Provider,
		params.Model,
		params.TimeoutSeconds,
	)
	if params.BaseURL != "" {
		desc += "，Base URL " + params.BaseURL
	}
	desc += "（仅填充表单，不保存，不修改 API Key，需管理员核对后手动提交）"
	return desc
}

func formatPageActionFields(fields map[string]string) string {
	keys := make([]string, 0, len(fields))
	for key := range fields {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		label := pageFilterFieldLabels[key]
		if label == "" {
			label = key
		}
		parts = append(parts, label+"="+fields[key])
	}
	return strings.Join(parts, "、")
}
