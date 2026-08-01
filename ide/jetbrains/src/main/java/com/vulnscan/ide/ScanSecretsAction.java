package com.vulnscan.ide;

import com.intellij.openapi.actionSystem.AnAction;
import com.intellij.openapi.actionSystem.AnActionEvent;
import com.intellij.openapi.project.Project;
import com.intellij.openapi.ui.Messages;
import org.jetbrains.annotations.NotNull;

import java.util.List;

public class ScanSecretsAction extends AnAction {
    @Override
    public void actionPerformed(@NotNull AnActionEvent e) {
        Project project = e.getProject();
        if (project == null || project.getBasePath() == null) {
            Messages.showErrorDialog("Open a project first", "VulnScan");
            return;
        }
        String api = System.getenv().getOrDefault("VULNSCAN_API_URL", "http://localhost:8080");
        String key = System.getenv().getOrDefault("VULNSCAN_API_KEY", "");
        try {
            List<String> findings = new VulnScanClient(api, key).scan("SECRETS", project.getBasePath());
            Messages.showInfoMessage(String.join("\n", findings.stream().limit(40).toList()),
                    "VulnScan SECRETS (" + findings.size() + " findings)");
        } catch (Exception ex) {
            Messages.showErrorDialog(ex.getMessage(), "VulnScan");
        }
    }
}
