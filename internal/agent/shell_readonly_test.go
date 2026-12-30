package agent

import "testing"

func TestEvaluateReadOnlyShellPolicy(t *testing.T) {
	allowed := [][]string{
		{"kubectl", "get", "pods", "-A", "-o", "wide"},
		{"kubectl", "get", "secrets", "-n", "default"},
		{"kubectl", "describe", "deployment", "tasks-api", "-n", "tasks-stack"},
		{"kubectl", "diff", "-f", "manifest.yaml"},
		{"kubectl", "logs", "deploy/tasks-api", "--tail", "50"},
		{"kubectl", "rollout", "status", "deployment/tasks-api"},
		{"kubectl", "auth", "can-i", "get", "pods"},
		{"kubectl", "config", "current-context"},
		{"helm", "list", "-A"},
		{"helm", "get", "manifest", "arc-runner"},
		{"tk", "diff", "environments/default"},
		{"tofu", "validate"},
		{"tofu", "plan"},
		{"tofu", "fmt", "-check"},
		{"aws", "ec2", "describe-instances", "--region", "us-east-1"},
		{"aws", "sts", "get-caller-identity"},
		{"aws", "s3", "ls"},
		{"aws", "ssm", "get-parameter", "--name", "/app/public-endpoint"},
		{"gcloud", "compute", "instances", "list", "--project", "demo-proj"},
		{"gcloud", "container", "clusters", "describe", "prod-gke"},
		{"az", "vm", "list", "-o", "json"},
		{"doctl", "kubernetes", "cluster", "list"},
		{"docker", "ps"},
		{"docker", "stats", "--no-stream"},
		{"docker", "compose", "ps"},
		{"git", "status"},
		{"git", "diff", "HEAD"},
		{"ip", "addr", "show"},
		{"ss", "-tulpn"},
		{"ping", "-c", "3", "1.1.1.1"},
		{"df", "-h"},
		{"free", "-m"},
		{"sh", "-c", "kubectl get nodes && helm list -A"},
	}

	for _, argv := range allowed {
		if err := EvaluateReadOnlyShellPolicy(argv); err != nil {
			t.Errorf("expected readonly command %v to be allowed, got error: %v", argv, err)
		}
	}

	blocked := [][]string{
		{"kubectl", "apply", "-f", "deploy.yaml"},
		{"kubectl", "delete", "pod", "api-0"},
		{"kubectl", "exec", "-it", "api-0", "--", "sh"},
		{"kubectl", "get", "secret", "db-creds", "-o", "yaml"},
		{"kubectl", "get", "secrets", "-o=jsonpath={.items}"},
		{"kubectl", "get", "pod,secret", "-o", "json"},
		{"kubectl", "config", "view", "--raw"},
		{"kubectl", "logs", "-f", "api-0"},
		{"helm", "upgrade", "rel", "./chart"},
		{"helm", "get", "values", "rel"},
		{"tk", "apply", "environments/default"},
		{"tofu", "apply", "-auto-approve"},
		{"tofu", "plan", "-out=plan.tfplan"},
		{"tofu", "state", "pull"},
		{"aws", "secretsmanager", "get-secret-value", "--secret-id", "prod/db"},
		{"aws", "ssm", "get-parameter", "--name", "/prod/db", "--with-decryption"},
		{"aws", "kms", "decrypt", "--ciphertext-blob", "fileb://enc"},
		{"aws", "s3api", "get-object", "--bucket", "b", "--key", "k", "out.txt"},
		{"aws", "ec2", "terminate-instances", "--instance-ids", "i-123"},
		{"gcloud", "secrets", "versions", "access", "latest", "--secret=db"},
		{"gcloud", "auth", "print-access-token"},
		{"az", "keyvault", "secret", "show", "--vault-name", "kv", "--name", "db"},
		{"az", "aks", "get-credentials", "-g", "rg", "-n", "aks"},
		{"doctl", "kubernetes", "cluster", "kubeconfig", "save", "c1"},
		{"docker", "exec", "c1", "cat", "/etc/shadow"},
		{"docker", "stats"},
		{"ip", "route", "del", "default"},
		{"ping", "1.1.1.1"},
		{"tail", "-f", "server.log"},
		{"yq", "-i", ".a = 1", "config.yaml"},
		{"cat", ".env"},
		{"cat", "./kubeconfig"},
		{"sh", "-c", "kubectl get pods > pods.txt"},
		{"sh", "-c", "echo test | sh"},
		{"rm", "-rf", "build"},
	}

	for _, argv := range blocked {
		if err := EvaluateReadOnlyShellPolicy(argv); err == nil {
			t.Errorf("expected readonly command %v to be BLOCKED, but it was allowed", argv)
		}
	}
}
