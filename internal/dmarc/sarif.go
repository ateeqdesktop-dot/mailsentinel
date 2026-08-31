package dmarc

// ToSARIF maps deterministic MailSentinel findings to SARIF 2.1.0.
func ToSARIF(result Result) map[string]any {
	results := make([]map[string]any, 0, len(result.Findings))
	for _, finding := range result.Findings {
		level := "warning"
		if finding.Severity == "high" {
			level = "error"
		}
		results = append(results, map[string]any{
			"ruleId": finding.Code,
			"level":  level,
			"message": map[string]string{
				"text": finding.Message,
			},
			"properties": map[string]string{
				"source_ip":   finding.SourceIP,
				"fingerprint": finding.Fingerprint,
			},
		})
	}
	return map[string]any{
		"version": "2.1.0",
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"runs": []map[string]any{{
			"tool":    map[string]any{"driver": map[string]any{"name": "MailSentinel", "version": "1.0.0"}},
			"results": results,
		}},
	}
}
