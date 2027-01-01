package httpapi

import "net/http"

func (s *Server) routes(mux *http.ServeMux) {
	h := func(pattern string, min role, fn handlerFunc) { s.handle(mux, pattern, min, fn) }

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if err := s.db.Ping(r.Context()); err != nil {
			http.Error(w, "db unavailable", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok"))
	})

	// auth (public)
	h("GET /api/auth/config", rolePublic, s.authConfig)
	h("POST /api/setup", rolePublic, s.setup)
	h("POST /api/auth/login", rolePublic, s.login)
	h("POST /api/auth/totp", rolePublic, s.loginTOTP)
	h("POST /api/auth/logout", rolePublic, s.logout)
	h("GET /api/auth/me", rolePublic, s.me)
	h("GET /api/auth/oidc/{id}/start", rolePublic, s.oidcStart)
	h("GET /api/auth/oidc/{id}/callback", rolePublic, s.oidcCallback)

	// own account
	h("POST /api/me/password", roleViewer, s.changePassword)
	h("POST /api/me/totp/setup", roleViewer, s.totpSetup)
	h("POST /api/me/totp/enable", roleViewer, s.totpEnable)
	h("POST /api/me/totp/disable", roleViewer, s.totpDisable)
	h("POST /api/me/sessions/revoke", roleViewer, s.revokeSessions)
	h("GET /api/tokens", roleViewer, s.listTokens)
	h("POST /api/tokens", roleViewer, s.createToken)
	h("DELETE /api/tokens/{id}", roleViewer, s.deleteToken)

	// overview
	h("GET /api/search", roleViewer, s.search)
	h("GET /api/dashboard", roleViewer, s.dashboard)
	h("GET /api/alerts", roleViewer, s.listAlerts)
	h("GET /api/dashboard/dismissed", roleViewer, s.listDismissed)
	h("POST /api/dashboard/dismissed", roleEditor, s.dismissIssue)
	h("DELETE /api/dashboard/dismissed", roleEditor, s.restoreIssue)
	h("GET /api/ignored-networks", roleViewer, s.listIgnoredNetworks)
	h("POST /api/ignored-networks", roleAdmin, s.addIgnoredNetwork)
	h("DELETE /api/ignored-networks", roleAdmin, s.deleteIgnoredNetwork)
	h("GET /api/map", roleViewer, s.topology)
	h("GET /api/heatmap", roleViewer, s.heatmap)

	// assets
	h("GET /api/assets", roleViewer, s.listAssets)
	h("GET /api/assets/export.csv", roleViewer, s.exportAssets)
	h("POST /api/assets/import", roleEditor, s.relinks(s.importAssets))
	h("POST /api/assets", roleEditor, s.relinks(s.createAsset))
	h("POST /api/assets/merge", roleEditor, s.relinks(s.mergeAssets))
	h("GET /api/assets/{id}", roleViewer, s.getAsset)
	h("PATCH /api/assets/{id}", roleEditor, s.relinks(s.updateAsset))
	h("DELETE /api/assets/{id}", roleEditor, s.relinks(s.deleteAsset))
	h("POST /api/assets/{id}/unlock", roleEditor, s.unlockField)
	h("GET /api/assets/{id}/history", roleViewer, s.assetHistory)
	h("GET /api/assets/{id}/impact", roleViewer, s.assetImpact)
	h("GET /api/assets/{id}/graph", roleViewer, s.assetGraph)
	h("POST /api/assets/{id}/interfaces", roleEditor, s.createInterface)
	h("POST /api/assets/{id}/ips", roleEditor, s.relinks(s.createIP))
	h("POST /api/assets/{id}/hidden-ips", roleEditor, s.hideIP)
	h("DELETE /api/assets/{id}/hidden-ips", roleEditor, s.unhideIP)
	h("GET /api/assets/{id}/vulnerabilities", roleViewer, s.assetVulns)
	h("GET /api/assets/{id}/dns", roleViewer, s.assetDNS)
	h("GET /api/assets/{id}/costs", roleViewer, s.assetCosts)
	h("PUT /api/assets/{id}/cost-override", roleEditor, s.setCostOverride)
	h("DELETE /api/interfaces/{id}", roleEditor, s.deleteInterface)
	h("POST /api/relations", roleEditor, s.createRelation)
	h("DELETE /api/relations/{id}", roleEditor, s.deleteRelation)
	h("POST /api/records/{id}/split", roleEditor, s.relinks(s.splitRecord))
	h("GET /api/merge-candidates", roleViewer, s.listCandidates)
	h("POST /api/merge-candidates/{id}", roleEditor, s.relinks(s.decideCandidate))

	// vulnerabilities
	h("GET /api/vulnerabilities", roleViewer, s.listVulns)
	h("GET /api/vulnerabilities/{cve}", roleViewer, s.getVuln)
	h("POST /api/vulnerabilities/{cve}/accept", roleEditor, s.acceptVuln)
	h("DELETE /api/vulnerabilities/{cve}/accept", roleEditor, s.unacceptVuln)

	// attack surface management
	h("GET /api/asm", roleViewer, s.asmSummary)
	h("GET /api/asm/hosts", roleViewer, s.asmHosts)
	h("GET /api/asm/hosts/{id}", roleViewer, s.asmHost)
	h("GET /api/asm/services", roleViewer, s.asmServices)
	h("GET /api/asm/facts", roleViewer, s.asmFacts)
	h("GET /api/asm/certs", roleViewer, s.asmCerts)
	h("GET /api/asm/vulnerabilities", roleViewer, s.asmVulns)
	h("GET /api/asm/events", roleViewer, s.asmEvents)
	h("POST /api/asm/events/{id}/done", roleEditor, s.asmEventDone)
	h("DELETE /api/asm/events/{id}/done", roleEditor, s.asmEventReopen)
	h("GET /api/asm/targets", roleViewer, s.asmTargets)
	h("GET /api/asm/targets/preview", roleViewer, s.asmPreviewTarget)
	h("POST /api/asm/targets", roleAdmin, s.asmAddTarget)
	h("DELETE /api/asm/targets/{id}", roleAdmin, s.asmDeleteTarget)
	h("POST /api/asm/scan", roleEditor, s.asmScan)

	// costs and cost planning
	h("GET /api/costs", roleViewer, s.costOverview)
	h("GET /api/costs/resources", roleViewer, s.costResources)
	h("GET /api/cost-items", roleViewer, s.listCostItems)
	h("POST /api/cost-items", roleEditor, s.saveCostItem)
	h("PUT /api/cost-items/{id}", roleEditor, s.saveCostItem)
	h("DELETE /api/cost-items/{id}", roleEditor, s.deleteCostItem)
	h("PUT /api/budgets", roleEditor, s.putBudgets)

	// DNS inventory
	h("GET /api/dns", roleViewer, s.listDNS)
	h("POST /api/dns", roleEditor, s.relinks(s.createDNS))
	h("POST /api/dns/check", roleEditor, s.checkDNS)
	h("PATCH /api/dns/{id}", roleEditor, s.relinks(s.updateDNS))
	h("DELETE /api/dns/{id}", roleEditor, s.relinks(s.deleteDNS))

	// IPAM
	h("GET /api/sites", roleViewer, s.listSites)
	h("POST /api/sites", roleEditor, s.saveSite)
	h("PUT /api/sites/{id}", roleEditor, s.saveSite)
	h("DELETE /api/sites/{id}", roleEditor, s.deleteRow("sites", "site"))
	h("GET /api/vrfs", roleViewer, s.listVRFs)
	h("POST /api/vrfs", roleEditor, s.saveVRF)
	h("PUT /api/vrfs/{id}", roleEditor, s.saveVRF)
	h("DELETE /api/vrfs/{id}", roleEditor, s.deleteRow("vrfs", "vrf"))
	h("GET /api/vlans", roleViewer, s.listVLANs)
	h("POST /api/vlans", roleEditor, s.saveVLAN)
	h("PUT /api/vlans/{id}", roleEditor, s.saveVLAN)
	h("DELETE /api/vlans/{id}", roleEditor, s.deleteRow("vlans", "vlan"))
	h("GET /api/prefixes", roleViewer, s.listPrefixes)
	h("POST /api/prefixes", roleEditor, s.savePrefix)
	h("POST /api/prefixes/import", roleEditor, s.importPrefixes)
	h("GET /api/prefixes/{id}", roleViewer, s.getPrefix)
	h("PUT /api/prefixes/{id}", roleEditor, s.savePrefix)
	h("DELETE /api/prefixes/{id}", roleEditor, s.deletePrefix)
	h("POST /api/prefixes/{id}/next-free", roleViewer, s.nextFree)
	h("POST /api/prefixes/{id}/ranges", roleEditor, s.saveRange)
	h("DELETE /api/ranges/{id}", roleEditor, s.deleteRow("ip_ranges", "range"))
	h("GET /api/ips", roleViewer, s.listIPs)
	h("POST /api/ips", roleEditor, s.relinks(s.createIP))
	h("PATCH /api/ips/{id}", roleEditor, s.relinks(s.updateIP))
	h("DELETE /api/ips/{id}", roleEditor, s.relinks(s.deleteIP))

	// data sources
	h("GET /api/connectors", roleViewer, s.listConnectors)
	h("POST /api/connectors", roleAdmin, s.saveConnector)
	h("GET /api/connectors/{id}", roleViewer, s.getConnector)
	h("GET /api/connectors/{id}/scan-status", roleViewer, s.scanStatus)
	h("PUT /api/connectors/{id}", roleAdmin, s.saveConnector)
	h("DELETE /api/connectors/{id}", roleAdmin, s.deleteConnector)
	h("POST /api/connectors/{id}/test", roleAdmin, s.testConnector)
	h("POST /api/connectors/{id}/sync", roleEditor, s.syncConnector)
	h("GET /api/records", roleViewer, s.listRecords)

	// agents (remote collectors)
	h("GET /api/agents", roleViewer, s.listAgents)
	h("POST /api/agents", roleAdmin, s.createAgent)
	h("PATCH /api/agents/{id}", roleAdmin, s.updateAgent)
	h("DELETE /api/agents/{id}", roleAdmin, s.deleteAgent)
	h("POST /api/agents/{id}/rotate-token", roleAdmin, s.rotateAgentToken)
	h("GET /api/agent-jobs/{id}", roleViewer, s.getAgentJob)

	// agent-side API: own token type, never a user principal
	a := func(pattern string, maxBody int64, fn handlerFunc) { s.agentHandle(mux, pattern, maxBody, fn) }
	a("POST /api/agent/v1/register", agentMaxBody, s.agentRegister)
	a("GET /api/agent/v1/poll", agentMaxBody, s.agentPoll)
	a("GET /api/agent/v1/config", agentMaxBody, s.agentGetConfig)
	a("POST /api/agent/v1/results/{id}", agentMaxResults, s.agentResults)
	a("POST /api/agent/v1/jobs/{id}/result", agentMaxBody, s.agentJobResult)

	// administration – changes to identities and security settings need a
	// signed-in admin, not an API token: a token could otherwise create a new
	// admin with a password and so escape "tokens cannot mint tokens".
	h("GET /api/users", roleAdmin, s.listUsers)
	h("POST /api/users", roleAdmin, sessionOnly(s.createUser))
	h("PATCH /api/users/{id}", roleAdmin, sessionOnly(s.updateUser))
	h("DELETE /api/users/{id}", roleAdmin, sessionOnly(s.deleteUser))
	h("GET /api/oidc-providers", roleAdmin, s.listProviders)
	h("POST /api/oidc-providers", roleAdmin, sessionOnly(s.createProvider))
	h("PUT /api/oidc-providers/{id}", roleAdmin, sessionOnly(s.updateProvider))
	h("DELETE /api/oidc-providers/{id}", roleAdmin, sessionOnly(s.deleteProvider))
	h("GET /api/settings", roleViewer, s.getSettings)
	h("PUT /api/settings", roleAdmin, sessionOnly(s.putSettings))
	h("GET /api/audit", roleAdmin, s.listAudit)

	// export to DFIR-IRIS: it sends the inventory out, so only a signed-in
	// admin may change where to.
	h("GET /api/iris-export", roleAdmin, s.getIRISExport)
	h("PUT /api/iris-export", roleAdmin, sessionOnly(s.saveIRISExport))
	h("DELETE /api/iris-export", roleAdmin, sessionOnly(s.deleteIRISExport))
	h("POST /api/iris-export/test", roleAdmin, sessionOnly(s.testIRISExport))
	h("POST /api/iris-export/preview", roleAdmin, sessionOnly(s.previewIRISExport))
	h("POST /api/iris-export/run", roleAdmin, s.runIRISExport)
}
