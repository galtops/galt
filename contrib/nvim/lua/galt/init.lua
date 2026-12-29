-- ============================================================================
-- Galt Neovim Plugin (contrib/nvim/lua/galt/init.lua)
-- Zero-dependency pure-Lua integration for Neovim 0.10+ / 0.13+ & Kickstart.nvim.
--
-- Features:
--   * Non-blocking async CLI execution via `vim.system` + `vim.schedule_wrap`
--   * Automatic filetype / filename -> Cartridge `capability_tag` inference
--   * Visual-selection line-range & snippet context injection (`<leader>ae`)
--   * Interactive 3-step project generator (`:GaltNew` / `<leader>an`)
--   * 3-Tier Hierarchical DAG Batcher runner (`:GaltBatch` / `<leader>ab`)
--   * Right-hand vertical terminal splits for `galt chat` & OpenCode MCP
--   * Live 4-Tier Quota-Shield routing & OCI container sandbox switchers
--   * Automatic `:checktime` buffer reload + `gitsigns.nvim` hunk refresh
-- ============================================================================

local M = {}

-- Plugin & required CLI floor versions (SemVer 2.0.0), inspected by `:GaltVersion`.
M.PLUGIN_VERSION = '0.2.0'
M.MIN_CLI_VERSION = '0.2.0'

local function detect_repo_root()
  local info = debug and debug.getinfo and debug.getinfo(1, 'S')
  local src = info and info.source or ''
  if type(src) == 'string' and src:sub(1, 1) == '@' then
    local raw_path = src:sub(2)
    local real_path = (vim.uv and vim.uv.fs_realpath and vim.uv.fs_realpath(raw_path)) or raw_path
    local lua_file = vim.fn.fnamemodify(real_path, ':p')
    -- contrib/nvim/lua/galt/init.lua -> 4 levels up is the Galt repo root
    local candidate = vim.fn.fnamemodify(lua_file, ':h:h:h:h:h')
    if candidate ~= '' and vim.fn.isdirectory(candidate .. '/cartridges') == 1 then
      return candidate
    end
  end
  return vim.fn.getcwd()
end

local DEFAULT_REPO_ROOT = detect_repo_root()

local PROVIDER_CHOICES = {
  {
    id = 'auto',
    label = '1. auto              ($0 Local GPUs -> ~$0.002 OpenRouter Shield -> Frontier CLI)',
  },
  {
    id = 'auto_no_shield',
    label = '2. auto_no_shield    ($0 Local GPUs -> Frontier CLI, Bypass OpenRouter)',
  },
  {
    id = 'local_only',
    label = '3. local_only        ($0 Local GPUs Only — 100% Clean-Room Trainable)',
  },
  {
    id = 'metered',
    label = '4. metered           (~$0.002 OpenRouter DeepSeek-V3 MoE Quota Shield)',
  },
  {
    id = 'architect',
    label = '5. architect         (Frontier Subscription CLI — Claude / Cursor / agy)',
  },
}

local SANDBOX_CHOICES = {
  { id = 'none', label = 'none   (Host clean-env verification — fastest, uses .venv & mise shims)' },
  { id = 'docker', label = 'docker (Air-gapped --network=none --cap-drop=ALL Docker staging container)' },
  { id = 'podman', label = 'podman (Rootless --userns=keep-id air-gapped Podman staging container)' },
}

local SHELL_CHOICES = {
  { id = 'off', label = 'off     (Default: mid-loop Cartridge run_verification only, 100% clean-room trainable)' },
  { id = 'sandbox', label = 'sandbox (Air-gapped --network=none --cap-drop=ALL container run_command)' },
  { id = 'prompt', label = 'prompt  (Guardrailed host run_command with interactive [y/n/p/b] approval in :GaltChat)' },
  { id = 'auto', label = 'auto    (Autonomous guardrailed host run_command — all workstation safety rules enforced)' },
}

local REVIEW_CHOICES = {
  { id = 'off', label = 'off       (Default: fast single-model turns; run /review or :GaltReview on demand)' },
  { id = 'tier-up', label = 'tier-up   (Auto 3-verdict review via OpenRouter ~$0.002 -> Frontier CLI; Worker stays in VRAM)' },
  { id = 'local', label = 'local     (Clean-room $0 VRAM swap review with secondary local model, trainable=true)' },
  { id = 'architect', label = 'architect (Auto 3-verdict read-only review via Frontier Subscription CLI)' },
}

local ROOT_MARKERS = {
  '.git',
  'go.mod',
  'mise.toml',
  'pyproject.toml',
  'Cargo.toml',
  'jsonnetfile.json',
  'Chart.yaml',
  'kustomization.yaml',
}

-- Resolve the `galt` static binary across $PATH and standard workstation locations.
local function resolve_default_bin()
  local from_path = vim.fn.exepath('galt')
  if type(from_path) == 'string' and from_path ~= '' then
    return from_path
  end
  local fallbacks = {
    vim.fn.expand('~/.local/bin/galt'),
    DEFAULT_REPO_ROOT .. '/bin/galt',
  }
  for _, candidate in ipairs(fallbacks) do
    if vim.fn.executable(candidate) == 1 then
      return candidate
    end
  end
  return fallbacks[1]
end

local function default_opencode_launcher()
  local script = DEFAULT_REPO_ROOT .. '/contrib/opencode/run-opencode.sh'
  if vim.fn.filereadable(script) == 1 then
    return script
  end
  return 'opencode'
end

local function build_defaults()
  return {
    bin = resolve_default_bin(),
    cartridges_dir = nil,
    env_file = nil,
    config_dir = nil,
    opencode_launcher = default_opencode_launcher(),
    provider = 'auto', -- 'auto' | 'auto_no_shield' | 'local_only' | 'openrouter' | 'metered' | 'architect' | '<provider_id>'
    no_shield = false, -- Per-session OpenRouter Quota-Shield bypass toggle
    auto_escalate_repeats = true, -- Auto-escalate reverted or repeated unsatisfactory edits to Frontier
    auto_escalate_streak = 2, -- Consecutive dissatisfaction edit prompts on same file before Frontier escalation
    model = '',
    sandbox = 'none', -- 'none' | 'docker' | 'podman'
    shell = 'off', -- 'off' | 'sandbox' | 'prompt'
    review = 'off', -- 'off' | 'tier-up' | 'local' | 'local:<model>' | 'metered' | 'architect'
    verify = true,
    capture_recipe = false,
    prune_budget = 4096,
    split_width = 0.38,
    register_keymaps = true,
  }
end

M.config = build_defaults()

-- Internal runtime state for floating report windows, escalation tracking & toggleable split terminals.
M._state = {
  last_report = nil, -- { title = string, lines = string[] }
  last_task = nil, -- Most recent :GaltEdit / :GaltVerify! spec for 1-keystroke :GaltEscalate (<leader>aE)
  file_edit_history = {}, -- Map[full_path] -> { pre_sha, post_sha, exit_code, was_non_frontier, unsatisfactory_count, raw_prompt }
  float_win = nil,
  float_buf = nil,
  terminals = {
    chat = { buf = nil, win = nil, job_id = nil },
    opencode = { buf = nil, win = nil, job_id = nil },
  },
  commands_registered = false,
}

-- Resolve the active `galt` executable, re-checking fallbacks if needed.
function M.resolve_bin()
  local configured = M.config and M.config.bin or ''
  if configured ~= '' and vim.fn.executable(configured) == 1 then
    return configured
  end
  local fallback = resolve_default_bin()
  if M.config then
    M.config.bin = fallback
  end
  return fallback
end

-- Refresh open buffers modified on disk by Galt and update gitsigns diff markers.
function M.refresh_buffers()
  vim.cmd('silent! checktime')
  pcall(function()
    local gs = package.loaded['gitsigns']
    if gs and type(gs.refresh) == 'function' then
      gs.refresh()
    end
  end)
end

-- Split arbitrary stdout/stderr output into clean newline-free lines safe for
-- `nvim_buf_set_lines` (stripping trailing CRs from CRLF streams).
local function to_clean_lines(text)
  if type(text) ~= 'string' or text == '' then
    return {}
  end
  local normalized = text:gsub('\r\n', '\n'):gsub('\r', '\n')
  return vim.split(normalized, '\n', { plain = true })
end

-- Infer Cartridge `capability_tag` from buffer filename, path, and filetype.
---@param bufnr? integer
---@return string
function M.detect_tag(bufnr)
  local buf = (bufnr and bufnr ~= 0) and bufnr or vim.api.nvim_get_current_buf()
  if not vim.api.nvim_buf_is_valid(buf) then
    return 'lang:go'
  end

  local full_path = vim.api.nvim_buf_get_name(buf) or ''
  local norm_path = full_path:gsub('\\', '/')
  local fname = vim.fs.basename(norm_path) or ''
  local lower_name = fname:lower()
  local ft = (vim.bo[buf].filetype or ''):lower()

  -- 1. mise task / toolchain manifests -> ops:mise
  if
    fname == 'mise.toml'
    or fname == '.mise.toml'
    or lower_name:match('^mise%..*%.toml$')
    or norm_path:match('/%.?mise/config%.toml$')
  then
    return 'ops:mise'
  end

  -- 2. OCI container builds & Compose stacks -> ops:containers
  if
    fname:match('^Dockerfile')
    or fname:match('^Containerfile')
    or lower_name:match('^docker%-compose.*%.ya?ml$')
    or lower_name:match('^compose.*%.ya?ml$')
    or ft == 'dockerfile'
  then
    return 'ops:containers'
  end

  -- 3. Go source & module files -> lang:go
  if
    ft == 'go'
    or ft == 'gomod'
    or ft == 'gowork'
    or ft == 'gotmpl'
    or lower_name == 'go.mod'
    or lower_name == 'go.sum'
    or lower_name:match('%.go$')
  then
    return 'lang:go'
  end

  -- 4. Python scripts & packages -> lang:python
  if ft == 'python' or lower_name == 'pyproject.toml' or lower_name:match('%.py$') then
    return 'lang:python'
  end

  -- 5. Rust crates -> lang:rust
  if ft == 'rust' or fname == 'Cargo.toml' or lower_name:match('%.rs$') then
    return 'lang:rust'
  end

  -- 6. Grafana Tanka & Jsonnet (plus OpenBao/Vault Jsonnet libraries) -> sec:vault / k8s:tanka
  if lower_name == 'vault.libsonnet' or lower_name == 'openbao.libsonnet' then
    return 'sec:vault'
  end
  if
    ft == 'jsonnet'
    or ft == 'libsonnet'
    or lower_name == 'jsonnetfile.json'
    or lower_name:match('%.jsonnet$')
    or lower_name:match('%.libsonnet$')
  then
    return 'k8s:tanka'
  end

  -- 6b. Helm charts, CRDs & Kustomize overlays -> k8s:helm-kustomize
  if
    fname == 'Chart.yaml'
    or lower_name == 'kustomization.yaml'
    or lower_name == 'kustomization.yml'
    or fname == 'Kustomization'
    or lower_name == 'helmfile.yaml'
    or lower_name == 'helmfile.yml'
    or norm_path:match('/overlays/')
    or norm_path:match('/crds/')
    or (lower_name == 'values.yaml' and vim.fn.filereadable(vim.fn.fnamemodify(norm_path, ':h') .. '/Chart.yaml') == 1)
  then
    return 'k8s:helm-kustomize'
  end

  -- 6c. OpenBao / HashiCorp Vault HCL server & policy configs -> sec:vault
  if lower_name == 'vault.hcl' or lower_name == 'openbao.hcl' or lower_name == 'bao.hcl' then
    return 'sec:vault'
  end

  -- 7. OpenTofu / HCL / Terragrunt -> iac:opentofu
  if
    ft == 'terraform'
    or ft == 'terraform-vars'
    or ft == 'hcl'
    or ft == 'tf'
    or ft == 'opentofu'
    or lower_name:match('%.tf$')
    or lower_name:match('%.tfvars$')
    or lower_name:match('%.hcl$')
  then
    return 'iac:opentofu'
  end

  -- 8. Ansible playbooks & roles -> config:ansible
  if
    ft == 'yaml.ansible'
    or ft == 'ansible'
    or lower_name == 'site.yml'
    or lower_name == 'site.yaml'
    or lower_name == 'ansible.cfg'
    or lower_name == 'inventory.ini'
    or lower_name == 'inventory.yml'
    or lower_name == 'inventory.yaml'
    or norm_path:match('/playbooks/')
    or norm_path:match('/roles/')
    or norm_path:match('/group_vars/')
    or norm_path:match('/host_vars/')
    or lower_name:match('^playbook.*%.ya?ml$')
  then
    return 'config:ansible'
  end

  -- 9. Linux shell & systemd units -> ops:linux
  if
    ft == 'sh'
    or ft == 'bash'
    or ft == 'zsh'
    or ft == 'systemd'
    or lower_name:match('%.sh$')
    or lower_name:match('%.bash$')
    or lower_name:match('%.zsh$')
    or lower_name:match('%.service$')
    or lower_name:match('%.timer$')
  then
    return 'ops:linux'
  end

  -- 9b. Architecture & engineering diagrams -> arch:diagrams
  if
    ft == 'mermaid'
    or ft == 'd2'
    or ft == 'dot'
    or ft == 'graphviz'
    or lower_name:match('%.mmd$')
    or lower_name:match('%.mermaid$')
    or lower_name:match('%.d2$')
    or lower_name:match('%.dot$')
    or lower_name:match('%.gv$')
  then
    return 'arch:diagrams'
  end

  -- 10. Default fallback -> lang:go
  return 'lang:go'
end

-- Detect workspace root for a buffer via project markers, falling back to cwd.
---@param bufnr? integer
---@return string
function M.detect_root(bufnr)
  local buf = (bufnr and bufnr ~= 0) and bufnr or vim.api.nvim_get_current_buf()
  if vim.api.nvim_buf_is_valid(buf) then
    local name = vim.api.nvim_buf_get_name(buf)
    if type(name) == 'string' and name ~= '' then
      local ok, root = pcall(vim.fs.root, buf, ROOT_MARKERS)
      if ok and type(root) == 'string' and root ~= '' then
        return root
      end
    end
  end

  local cwd = vim.fn.getcwd()
  local ok_cwd, cwd_root = pcall(vim.fs.root, cwd, ROOT_MARKERS)
  if ok_cwd and type(cwd_root) == 'string' and cwd_root ~= '' then
    return cwd_root
  end
  return cwd
end

-- Compute a workspace-relative path for `bufnr` inside `root`.
local function buffer_relpath(bufnr, root)
  local full = vim.api.nvim_buf_get_name(bufnr)
  if not full or full == '' then
    return nil
  end
  if root and root ~= '' and full:sub(1, #root + 1) == (root .. '/') then
    return full:sub(#root + 2)
  end
  return vim.fn.fnamemodify(full, ':.')
end

-- Open a centered rounded floating Markdown report window (`q` or `<Esc>` closes).
---@param lines string[]|string
---@param opts? { title?: string, record_last?: boolean }
function M.open_float(lines, opts)
  opts = opts or {}
  local title = opts.title or 'Galt Report'
  local clean_lines = type(lines) == 'string' and to_clean_lines(lines) or {}
  if type(lines) == 'table' then
    for _, item in ipairs(lines) do
      for _, sub in ipairs(to_clean_lines(tostring(item))) do
        table.insert(clean_lines, sub)
      end
    end
  end
  if #clean_lines == 0 then
    clean_lines = { '(no output)' }
  end

  if opts.record_last ~= false then
    M._state.last_report = {
      title = title,
      lines = vim.deepcopy(clean_lines),
    }
  end

  -- Close any previously open Galt floating report window first.
  if M._state.float_win and vim.api.nvim_win_is_valid(M._state.float_win) then
    pcall(vim.api.nvim_win_close, M._state.float_win, true)
  end

  local buf = vim.api.nvim_create_buf(false, true)
  vim.bo[buf].buftype = 'nofile'
  vim.bo[buf].bufhidden = 'wipe'
  vim.bo[buf].swapfile = false
  vim.bo[buf].filetype = 'markdown'

  vim.api.nvim_buf_set_lines(buf, 0, -1, false, clean_lines)
  vim.bo[buf].modifiable = false

  local ui_cols = math.max(vim.o.columns or 80, 40)
  local ui_lines = math.max((vim.o.lines or 24) - (vim.o.cmdheight or 1), 10)
  local width = math.max(32, math.min(ui_cols - 4, math.floor(ui_cols * 0.84)))
  local height = math.max(8, math.min(ui_lines - 4, math.max(12, math.min(#clean_lines + 2, math.floor(ui_lines * 0.80)))))
  local row = math.max(0, math.floor((ui_lines - height) / 2))
  local col = math.max(0, math.floor((ui_cols - width) / 2))

  local win = vim.api.nvim_open_win(buf, true, {
    relative = 'editor',
    row = row,
    col = col,
    width = width,
    height = height,
    style = 'minimal',
    border = 'rounded',
    title = ' ' .. title .. ' ',
    title_pos = 'center',
  })

  vim.wo[win].wrap = true
  vim.wo[win].linebreak = true
  vim.wo[win].cursorline = true

  local close_float = function()
    if vim.api.nvim_win_is_valid(win) then
      vim.api.nvim_win_close(win, true)
    end
  end

  vim.keymap.set('n', 'q', close_float, { buffer = buf, nowait = true, silent = true, desc = 'Close Galt report' })
  vim.keymap.set('n', '<Esc>', close_float, { buffer = buf, nowait = true, silent = true, desc = 'Close Galt report' })

  M._state.float_buf = buf
  M._state.float_win = win
  return buf, win
end

-- Reopen the most recent Galt floating report window (`:GaltLast` / `<leader>al`).
function M.show_last()
  local last = M._state.last_report
  if not last then
    vim.notify('[Galt] No previous report recorded in this session yet.', vim.log.levels.WARN)
    return
  end
  M.open_float(last.lines, { title = last.title, record_last = false })
end

-- Append global flags (`--config-dir`, `--env-file`) accepted by all `galt` commands.
local function append_global_flags(argv)
  if M.config.config_dir and M.config.config_dir ~= '' then
    table.insert(argv, '--config-dir')
    table.insert(argv, M.config.config_dir)
  end
  if M.config.env_file and M.config.env_file ~= '' and vim.fn.filereadable(M.config.env_file) == 1 then
    table.insert(argv, '--env-file')
    table.insert(argv, M.config.env_file)
  end
end

-- Append `--cartridges-dir` for router-backed commands (`run`, `batch`, `chat`).
local function append_cartridges_flag(argv)
  if M.config.cartridges_dir and M.config.cartridges_dir ~= '' and vim.fn.isdirectory(M.config.cartridges_dir) == 1 then
    table.insert(argv, '--cartridges-dir')
    table.insert(argv, M.config.cartridges_dir)
  end
end

local DISSATISFACTION_SIGNALS = {
  "didn't work",
  'did not work',
  "doesn't work",
  'does not work',
  'not working',
  "isn't working",
  'is not working',
  "won't work",
  'will not work',
  'not as expected',
  'still broken',
  'still wrong',
  'still failing',
  'still fails',
  'still buggy',
  "still doesn't",
  'still does not',
  'keeps failing',
  'keeps returning',
  'keep returning',
  "that's wrong",
  'thats wrong',
  'that is wrong',
  'this is wrong',
  'completely wrong',
  'wrong output',
  'wrong result',
  'wrong behavior',
  'wrong behaviour',
  'bad result',
  'bad output',
  'undesirable',
  'unacceptable',
  'not what i asked',
  'not what i wanted',
  'not what i meant',
  'you missed',
  'you broke',
  'passes tests but',
  'passes the test but',
  'passed tests but',
  'passed the test but',
  'test passes but',
  'tests pass but',
  'try again',
  'redo this',
}

local function is_dissatisfaction_prompt(prompt)
  if type(prompt) ~= 'string' or prompt == '' then
    return false
  end
  local norm = prompt:lower():gsub('’', "'"):gsub('%s+', ' ')
  for _, sig in ipairs(DISSATISFACTION_SIGNALS) do
    if norm:find(sig, 1, true) ~= nil then
      return true
    end
  end
  return false
end

local function is_frontier_provider_mode(prov)
  local p = vim.trim(prov or 'auto')
  return p == 'architect'
    or p == 'frontier'
    or p == 'claude_cli'
    or p == 'cursor_agent'
    or p == 'google_agy'
end

local function is_no_shield_active()
  local prov = vim.trim(M.config.provider or 'auto')
  if prov == 'metered' or prov == 'openrouter' then
    return false
  end
  return (M.config.no_shield == true) or (prov == 'auto_no_shield') or (prov == 'auto-no-shield')
end

local function compute_file_or_buf_sha256(full_path, bufnr)
  if type(full_path) == 'string' and full_path ~= '' and vim.fn.filereadable(full_path) == 1 then
    local ok, lines = pcall(vim.fn.readfile, full_path, 'b')
    if ok and type(lines) == 'table' then
      return vim.fn.sha256(table.concat(lines, '\n'))
    end
  end
  if bufnr and vim.api.nvim_buf_is_valid(bufnr) then
    local lines = vim.api.nvim_buf_get_lines(bufnr, 0, -1, false)
    return vim.fn.sha256(table.concat(lines, '\n'))
  end
  return nil
end

-- Append `--provider`, `--tier`, and optional `--no-shield` flags according to active routing mode.
local function append_provider_routing_flags(argv, opts)
  opts = opts or {}
  if opts.force_frontier then
    table.insert(argv, '--provider')
    table.insert(argv, 'auto')
    table.insert(argv, '--tier')
    table.insert(argv, 'architect')
    table.insert(argv, '--no-shield')
    return
  end

  local prov = vim.trim(M.config.provider or 'auto')
  if prov == '' or prov == 'auto' or prov == 'auto_no_shield' or prov == 'auto-no-shield' then
    table.insert(argv, '--provider')
    table.insert(argv, 'auto')
    table.insert(argv, '--tier')
    table.insert(argv, 'local')
  elseif prov == 'metered' then
    table.insert(argv, '--provider')
    table.insert(argv, 'auto')
    table.insert(argv, '--tier')
    table.insert(argv, 'metered')
  elseif prov == 'architect' then
    table.insert(argv, '--provider')
    table.insert(argv, 'auto')
    table.insert(argv, '--tier')
    table.insert(argv, 'architect')
  else
    table.insert(argv, '--provider')
    table.insert(argv, prov)
  end

  if is_no_shield_active() then
    table.insert(argv, '--no-shield')
  end

  local model = vim.trim(M.config.model or '')
  if model ~= '' then
    table.insert(argv, '--model')
    table.insert(argv, model)
  end
end

-- Construct `galt run` argv for `:GaltEdit`, `:GaltEscalate`, `:GaltNew`, or `:GaltVerify`.
function M._build_run_argv(spec)
  local argv = { M.resolve_bin(), 'run' }
  append_global_flags(argv)
  append_cartridges_flag(argv)

  table.insert(argv, '--tag')
  table.insert(argv, spec.tag)

  if spec.work_dir and spec.work_dir ~= '' then
    table.insert(argv, '--work-dir')
    table.insert(argv, spec.work_dir)
  end

  append_provider_routing_flags(argv, { force_frontier = spec.force_frontier == true })

  if not spec.dry_run then
    table.insert(argv, '--mode')
    table.insert(argv, spec.mode or 'apply')
  end
  if spec.agent ~= false then
    table.insert(argv, '--agent')
    if M.config.shell == 'sandbox' or M.config.shell == 'auto' then
      table.insert(argv, '--shell')
      table.insert(argv, M.config.shell)
    end
    local rev_mode = spec.review or M.config.review
    if rev_mode and rev_mode ~= '' and rev_mode ~= 'off' and not spec.force_frontier and not spec.dry_run then
      table.insert(argv, '--review')
      table.insert(argv, rev_mode)
    end
  end
  if spec.prune_budget and spec.prune_budget > 0 then
    table.insert(argv, '--prune-budget')
    table.insert(argv, tostring(spec.prune_budget))
  end

  local do_verify = spec.verify
  if do_verify == nil then
    do_verify = M.config.verify
  end
  if do_verify then
    table.insert(argv, '--verify')
    if M.config.sandbox and M.config.sandbox ~= '' then
      table.insert(argv, '--sandbox')
      table.insert(argv, M.config.sandbox)
    end
  end

  if M.config.capture_recipe and not spec.dry_run and not spec.force_frontier then
    table.insert(argv, '--capture-recipe')
  end
  if spec.dry_run then
    table.insert(argv, '--dry-run')
  end

  table.insert(argv, '--prompt')
  table.insert(argv, spec.prompt)
  return argv
end

-- Execute an Galt CLI command asynchronously via `vim.system` without blocking UI.
---@param argv string[]
---@param opts { cwd: string, title: string, banner?: string, on_done?: fun(res: vim.SystemCompleted) }
function M.run_async(argv, opts)
  opts = opts or {}
  local bin = argv[1]
  if vim.fn.executable(bin) ~= 1 then
    vim.notify(
      string.format('[Galt] Executable not found: %s (run `mise run build` or check setup({ bin = ... }))', tostring(bin)),
      vim.log.levels.ERROR
    )
    return nil
  end

  local cwd = opts.cwd or M.detect_root(0)
  local title = opts.title or 'Galt'
  local started_ns = vim.uv.hrtime()

  vim.notify(opts.banner or string.format('[Galt] Running %s ...', title), vim.log.levels.INFO)

  return vim.system(
    argv,
    { cwd = cwd, text = true },
    vim.schedule_wrap(function(res)
      local elapsed_s = (vim.uv.hrtime() - started_ns) / 1e9
      M.refresh_buffers()

      local status_icon = (res.code == 0) and 'PASS' or string.format('FAIL (exit %d)', res.code)
      local report = {
        string.format('# %s — %s (%.2fs)', title, status_icon, elapsed_s),
        '',
        string.format('- **Workspace:** `%s`', cwd),
        string.format('- **Provider Mode:** `%s` | **Sandbox:** `%s`', M.config.provider, M.config.sandbox),
        string.format('- **Command:** `%s`', table.concat(argv, ' ')),
        '',
        '---',
        '',
      }

      if res.stdout and vim.trim(res.stdout) ~= '' then
        table.insert(report, '```text')
        for _, line in ipairs(to_clean_lines(vim.trim(res.stdout))) do
          table.insert(report, line)
        end
        table.insert(report, '```')
      end

      if res.stderr and vim.trim(res.stderr) ~= '' then
        table.insert(report, '')
        table.insert(report, '## Stderr / Diagnostics')
        table.insert(report, '```text')
        for _, line in ipairs(to_clean_lines(vim.trim(res.stderr))) do
          table.insert(report, line)
        end
        table.insert(report, '```')
      end

      if opts.on_done then
        pcall(opts.on_done, res)
      end

      M.open_float(report, {
        title = string.format('%s [%s]', title, status_icon),
      })

      local lvl = (res.code == 0) and vim.log.levels.INFO or vim.log.levels.ERROR
      vim.notify(
        string.format('[Galt] %s finished: %s (%.2fs) — press q/<Esc> to close float or <leader>al to reopen', title, status_icon, elapsed_s),
        lvl
      )
    end)
  )
end

-- Extract active visual selection or Ex range (`:'<,'>GaltEdit`) if present.
local function capture_selection_context(bufnr, root, cmd_opts)
  local start_line, end_line

  if cmd_opts and cmd_opts.range and cmd_opts.range > 0 then
    start_line = cmd_opts.line1
    end_line = cmd_opts.line2
  else
    local mode = vim.fn.mode()
    if mode == 'v' or mode == 'V' or mode == '\22' then
      local l1 = vim.fn.getpos('v')[2]
      local l2 = vim.fn.getpos('.')[2]
      start_line = math.min(l1, l2)
      end_line = math.max(l1, l2)
      -- Leave Visual mode cleanly before opening `vim.ui.input` or running job.
      local esc = vim.api.nvim_replace_termcodes('<Esc>', true, false, true)
      vim.api.nvim_feedkeys(esc, 'nx', false)
    end
  end

  local rel = buffer_relpath(bufnr, root)
  if not start_line or not end_line then
    return nil, rel
  end

  local lines = vim.api.nvim_buf_get_lines(bufnr, start_line - 1, end_line, false)
  local ft = vim.bo[bufnr].filetype or ''
  local header = rel and string.format('Target file: `%s` (lines %d-%d)', rel, start_line, end_line)
    or string.format('Selected buffer lines %d-%d', start_line, end_line)

  local block = table.concat({
    header,
    string.format('```%s', ft),
    table.concat(lines, '\n'),
    '```',
  }, '\n')
  return block, rel, start_line, end_line
end

-- Evaluate whether a follow-up `:GaltEdit` on `full_path` should automatically
-- escalate to Frontier Architect because the prior non-frontier edit failed,
-- was reverted/undone by the user, or received repeated dissatisfaction prompts.
function M._check_auto_escalation(full_path, pre_sha, user_prompt, force_frontier)
  if force_frontier then
    return true, 'explicit frontier escalation', 0
  end
  if M.config.auto_escalate_repeats == false or is_frontier_provider_mode(M.config.provider) then
    return false, nil, 0
  end
  if type(full_path) ~= 'string' or full_path == '' then
    return false, nil, 0
  end

  local prev = M._state.file_edit_history[full_path]
  if not prev or not prev.was_non_frontier then
    return false, nil, 0
  end

  local streak = prev.unsatisfactory_count or 0
  local threshold = tonumber(M.config.auto_escalate_streak) or 2
  if threshold < 1 then
    threshold = 2
  end

  -- 1. User undid/reverted the prior non-frontier disk edit (e.g. via `u` + `:w` or `gitsigns` `<leader>hr`).
  if
    pre_sha
    and prev.pre_sha
    and prev.post_sha
    and prev.post_sha ~= prev.pre_sha
    and pre_sha == prev.pre_sha
  then
    return true, 'detected reverted prior non-frontier edit', 0
  end

  -- 2. Prior non-frontier edit exited non-zero (compile/test failure not rescued).
  if prev.exit_code and prev.exit_code ~= 0 then
    return true, 'prior non-frontier edit failed verification', 0
  end

  -- 3. Repeated user dissatisfaction prompts on the same file (even when tests passed!).
  if is_dissatisfaction_prompt(user_prompt) then
    streak = streak + 1
    if streak >= threshold then
      return true, string.format('%d consecutive unsatisfactory non-frontier edits', streak), 0
    end
    return false, nil, streak
  end

  return false, nil, 0
end

-- `:GaltEdit [prompt]` (`<leader>ae` in Normal and Visual mode)
function M.edit(cmd_opts)
  cmd_opts = cmd_opts or {}
  local bufnr = vim.api.nvim_get_current_buf()

  -- Save modified named buffer first so Galt's `read_file` / `edit_file` sees latest disk bytes.
  local full_path = vim.api.nvim_buf_get_name(bufnr) or ''
  if vim.bo[bufnr].modified and vim.bo[bufnr].buftype == '' and full_path ~= '' then
    vim.cmd('silent! write')
  end

  local root = M.detect_root(bufnr)
  local tag = M.detect_tag(bufnr)
  local sel_context, rel_file, l1, l2 = capture_selection_context(bufnr, root, cmd_opts)
  local inline_prompt = vim.trim(cmd_opts.args or '')
  local explicit_frontier = cmd_opts.force_frontier == true

  local dispatch = function(user_prompt)
    local trimmed = vim.trim(user_prompt or '')
    if trimmed == '' then
      return
    end

    local pre_sha = compute_file_or_buf_sha256(full_path, bufnr)
    local do_frontier, esc_reason, next_streak =
      M._check_auto_escalation(full_path, pre_sha, trimmed, explicit_frontier)

    local full_prompt = trimmed
    if sel_context then
      full_prompt = sel_context .. '\n\nTask:\n' .. trimmed
    elseif rel_file and rel_file ~= '' then
      full_prompt = string.format('Target file: `%s`\n\nTask:\n%s', rel_file, trimmed)
    end

    local prev = (full_path ~= '') and M._state.file_edit_history[full_path] or nil
    if do_frontier and not explicit_frontier and prev and prev.raw_prompt and prev.raw_prompt ~= '' then
      full_prompt = full_prompt
        .. string.format(
          '\n\n[Escalation Context: Previous non-frontier edit (%s) for prompt %q did not satisfy expectations (%s). Inspect carefully and deliver a complete fix.]',
          tostring(prev.provider_used or M.config.provider),
          prev.raw_prompt,
          esc_reason or 'unsatisfactory prior output'
        )
    end

    local base_label = l1 and string.format('GaltEdit (%s %s:%d-%d)', tag, rel_file or 'buffer', l1, l2)
      or string.format('GaltEdit (%s %s)', tag, rel_file or vim.fs.basename(root))
    local label = do_frontier and (base_label .. ' [FRONTIER ESCALATED]') or base_label

    if do_frontier and not explicit_frontier then
      vim.notify(
        string.format('[Galt] Auto-escalating %s to Frontier Architect (%s) ...', base_label, esc_reason),
        vim.log.levels.WARN
      )
    end

    local argv = M._build_run_argv({
      tag = tag,
      work_dir = root,
      prune_budget = M.config.prune_budget,
      agent = true,
      force_frontier = do_frontier,
      prompt = full_prompt,
    })

    local active_prov_label = do_frontier and 'architect (frontier)'
      or (is_no_shield_active() and (tostring(M.config.provider) .. ' [no-shield]') or tostring(M.config.provider))

    M._state.last_task = {
      tag = tag,
      work_dir = root,
      prompt = full_prompt,
      raw_user_prompt = trimmed,
      rel_file = rel_file,
      full_path = full_path,
      bufnr = bufnr,
      title = base_label,
      provider_used = active_prov_label,
    }

    M.run_async(argv, {
      cwd = root,
      title = label,
      banner = string.format('[Galt] %s via %s ...', label, active_prov_label),
      on_done = function(res)
        local post_sha = compute_file_or_buf_sha256(full_path, bufnr)
        if M._state.last_task then
          M._state.last_task.exit_code = res.code
          M._state.last_task.stdout_excerpt = type(res.stdout) == 'string' and res.stdout:sub(1, 800) or ''
        end
        if full_path ~= '' then
          M._state.file_edit_history[full_path] = {
            pre_sha = pre_sha,
            post_sha = post_sha,
            exit_code = res.code,
            was_non_frontier = not do_frontier,
            unsatisfactory_count = do_frontier and 0 or next_streak,
            raw_prompt = trimmed,
            provider_used = active_prov_label,
          }
        end
      end,
    })
  end

  if inline_prompt ~= '' then
    dispatch(inline_prompt)
    return
  end

  local prefix = explicit_frontier and 'GaltEscalate Frontier' or 'Galt'
  local ask = l1 and string.format('[%s %s | %s:%d-%d] Edit prompt: ', prefix, tag, rel_file or 'buf', l1, l2)
    or string.format('[%s %s | %s] Edit prompt: ', prefix, tag, rel_file or vim.fs.basename(root))
  vim.ui.input({ prompt = ask }, dispatch)
end

-- `:GaltEscalate [optional feedback]` (`<leader>aE` in Normal and Visual mode)
-- Re-executes the last non-frontier edit/verify task directly on Frontier Architect
-- (`--provider auto --tier architect --no-shield`) even when tests passed, or runs
-- a visual-selection edit directly on Frontier when invoked in Visual mode.
function M.escalate(cmd_opts)
  cmd_opts = cmd_opts or {}
  local mode = vim.fn.mode()
  local has_visual = (cmd_opts.range and cmd_opts.range > 0) or mode == 'v' or mode == 'V' or mode == '\22'
  local last = M._state.last_task

  -- If invoked on a fresh visual selection or before any prior task in this session,
  -- dispatch directly as a Frontier Architect `:GaltEdit`.
  if has_visual or not last then
    M.edit({
      args = cmd_opts.args,
      range = cmd_opts.range,
      line1 = cmd_opts.line1,
      line2 = cmd_opts.line2,
      force_frontier = true,
    })
    return
  end

  -- Save current buffer first in case the user undid/reverted the undesirable edit via `u` or `gitsigns`.
  local cur_buf = vim.api.nvim_get_current_buf()
  if vim.bo[cur_buf].modified and vim.bo[cur_buf].buftype == '' and vim.api.nvim_buf_get_name(cur_buf) ~= '' then
    vim.cmd('silent! write')
  end

  local run_rescue = function(feedback)
    if feedback == nil then
      return
    end
    local trimmed_fb = vim.trim(feedback)
    local rescue_prompt = table.concat({
      'The user escalated the previous non-frontier specialist attempt because its result was unsatisfactory (even if tests passed).',
      '',
      '### Original Task',
      last.prompt,
    }, '\n')

    if trimmed_fb ~= '' then
      rescue_prompt = rescue_prompt .. '\n\n### Why Previous Output Was Rejected / User Feedback\n' .. trimmed_fb
    end
    if last.provider_used then
      rescue_prompt = rescue_prompt
        .. string.format('\n\n### Previous Attempt Metadata\nProvider mode: %s (exit=%s)', tostring(last.provider_used), tostring(last.exit_code or 0))
    end

    local argv = M._build_run_argv({
      tag = last.tag,
      work_dir = last.work_dir,
      prune_budget = M.config.prune_budget,
      agent = true,
      force_frontier = true,
      prompt = rescue_prompt,
    })

    local title = string.format('GaltEscalate -> Frontier (%s)', last.title or last.tag)
    M.run_async(argv, {
      cwd = last.work_dir,
      title = title,
      banner = string.format('[Galt] Escalating %s to Frontier Architect ...', last.title or last.tag),
      on_done = function(res)
        if last.full_path and last.full_path ~= '' then
          local post_sha = compute_file_or_buf_sha256(last.full_path, last.bufnr)
          M._state.file_edit_history[last.full_path] = {
            pre_sha = post_sha,
            post_sha = post_sha,
            exit_code = res.code,
            was_non_frontier = false,
            unsatisfactory_count = 0,
            raw_prompt = last.raw_user_prompt or '',
            provider_used = 'architect (frontier)',
          }
        end
      end,
    })
  end

  local inline_fb = vim.trim(cmd_opts.args or '')
  if inline_fb ~= '' then
    run_rescue(inline_fb)
    return
  end

  vim.ui.input({
    prompt = string.format('[GaltEscalate -> Frontier | %s] Optional feedback (Enter to re-run as-is): ', last.rel_file or last.tag),
  }, run_rescue)
end

-- Discover newly generated source files inside `target_dir` and open them in buffers.
local function open_generated_files(target_dir)
  if vim.fn.isdirectory(target_dir) ~= 1 then
    return
  end
  vim.cmd('tcd ' .. vim.fn.fnameescape(target_dir))

  local found = vim.fs.find(function(name, path)
    if path:match('/%.git/') or path:match('/%.venv/') or path:match('/target/') or path:match('/node_modules/') then
      return false
    end
    return name:match('%.go$')
      or name:match('%.py$')
      or name:match('%.rs$')
      or name:match('%.jsonnet$')
      or name:match('%.libsonnet$')
      or name:match('%.tf$')
      or name:match('%.hcl$')
      or name:match('%.ya?ml$')
      or name:match('%.sh$')
      or name:match('%.service$')
      or name:match('%.mmd$')
      or name:match('%.d2$')
      or name:match('%.dot$')
      or name:match('%.svg$')
      or name == 'Dockerfile'
      or name:match('^Dockerfile%.')
      or name == 'Containerfile'
      or name == 'mise.toml'
      or name == 'go.mod'
  end, { path = target_dir, type = 'file', limit = 12 })

  -- Prefer opening implementation files over go.mod first.
  table.sort(found, function(a, b)
    local a_mod = a:match('go%.mod$') and 1 or 0
    local b_mod = b:match('go%.mod$') and 1 or 0
    if a_mod ~= b_mod then
      return a_mod < b_mod
    end
    return a < b
  end)

  for i, file in ipairs(found) do
    if i == 1 then
      vim.cmd('edit ' .. vim.fn.fnameescape(file))
    else
      vim.cmd('badd ' .. vim.fn.fnameescape(file))
    end
  end
end

-- `:GaltNew [dir tag prompt...]` (`<leader>an` in Normal mode)
function M.new_project(cmd_opts)
  cmd_opts = cmd_opts or {}
  local raw_args = vim.trim(cmd_opts.args or '')

  local launch_new = function(raw_dir, raw_tag, raw_prompt)
    local dir = vim.fn.expand(vim.trim(raw_dir or ''))
    local tag = vim.trim(raw_tag or 'lang:go')
    local prompt = vim.trim(raw_prompt or '')
    if dir == '' or tag == '' or prompt == '' then
      vim.notify('[Galt] :GaltNew cancelled (directory, tag, and prompt are required).', vim.log.levels.WARN)
      return
    end

    dir = vim.fn.fnamemodify(dir, ':p'):gsub('/+$', '')
    vim.fn.mkdir(dir, 'p')

    local argv = M._build_run_argv({
      tag = tag,
      work_dir = dir,
      prune_budget = 0, -- fresh project directory
      agent = true,
      prompt = prompt,
    })

    M.run_async(argv, {
      cwd = dir,
      title = string.format('GaltNew (%s -> %s)', tag, vim.fs.basename(dir)),
      banner = string.format('[Galt] Creating new %s project in %s ...', tag, dir),
      on_done = function()
        open_generated_files(dir)
      end,
    })
  end

  -- Direct single-line invocation: `:GaltNew ~/Projects/netscan lang:go Build a CIDR scanner`
  if raw_args ~= '' then
    local dir_tok, tag_tok, rest_prompt = raw_args:match('^(%S+)%s+(%S+:%S+)%s+(.+)$')
    if dir_tok and tag_tok and rest_prompt then
      launch_new(dir_tok, tag_tok, rest_prompt)
      return
    end
  end

  -- Interactive 3-step `vim.ui.input` wizard.
  vim.ui.input({ prompt = '[GaltNew 1/3] Target directory (e.g. ~/Projects/netscan): ' }, function(dir_input)
    if not dir_input or vim.trim(dir_input) == '' then
      return
    end
    vim.ui.input({ prompt = '[GaltNew 2/3] Cartridge tag: ', default = 'lang:go' }, function(tag_input)
      if not tag_input or vim.trim(tag_input) == '' then
        return
      end
      vim.ui.input({ prompt = '[GaltNew 3/3] Program specification: ', default = raw_args }, function(spec_input)
        if not spec_input or vim.trim(spec_input) == '' then
          return
        end
        launch_new(dir_input, tag_input, spec_input)
      end)
    end)
  end)
end

-- `:GaltBatch [goal]` (`<leader>ab` in Normal mode)
function M.batch(cmd_opts)
  cmd_opts = cmd_opts or {}
  local bufnr = vim.api.nvim_get_current_buf()
  local root = M.detect_root(bufnr)
  local inline_goal = vim.trim(cmd_opts.args or '')

  local dispatch = function(goal)
    local trimmed = vim.trim(goal or '')
    if trimmed == '' then
      return
    end

    local argv = { M.resolve_bin(), 'batch' }
    append_global_flags(argv)
    append_cartridges_flag(argv)

    table.insert(argv, '--work-dir')
    table.insert(argv, root)
    table.insert(argv, '--goal')
    table.insert(argv, trimmed)

    local prov = vim.trim(M.config.provider or 'auto')
    local arch = 'auto'
    if prov == 'architect' then
      arch = 'frontier'
    elseif
      prov ~= ''
      and prov ~= 'auto'
      and prov ~= 'auto_no_shield'
      and prov ~= 'auto-no-shield'
      and prov ~= 'metered'
    then
      arch = prov
    end
    table.insert(argv, '--architect')
    table.insert(argv, arch)
    if is_no_shield_active() then
      table.insert(argv, '--no-shield')
    end

    local model = vim.trim(M.config.model or '')
    if model ~= '' then
      table.insert(argv, '--architect-model')
      table.insert(argv, model)
    end

    if M.config.prune_budget and M.config.prune_budget > 0 then
      table.insert(argv, '--prune-budget')
      table.insert(argv, tostring(M.config.prune_budget))
    end
    if M.config.verify then
      table.insert(argv, '--verify')
    end
    if M.config.capture_recipe then
      table.insert(argv, '--capture-recipe')
    end

    M.run_async(argv, {
      cwd = root,
      title = string.format('GaltBatch (%s)', vim.fs.basename(root)),
      banner = string.format('[Galt] Running 3-Tier DAG Batcher in %s ...', root),
    })
  end

  if inline_goal ~= '' then
    dispatch(inline_goal)
    return
  end

  vim.ui.input({
    prompt = string.format('[GaltBatch | %s] Multi-file engineering goal: ', vim.fs.basename(root)),
  }, dispatch)
end

-- Check whether a terminal job_id is still alive.
local function job_is_running(job_id)
  if not job_id or job_id <= 0 then
    return false
  end
  local ok, res = pcall(vim.fn.jobwait, { job_id }, 0)
  return ok and type(res) == 'table' and res[1] == -1
end

-- Toggle a right-hand vertical terminal split (38% width by default).
local function toggle_right_terminal(slot_key, argv, root, title, force_restart)
  vim.o.autoread = true
  local slot = M._state.terminals[slot_key]

  -- If the split window is currently visible in this tabpage and !bang wasn't passed, toggle it closed.
  if not force_restart and slot.win and vim.api.nvim_win_is_valid(slot.win) then
    if vim.api.nvim_win_get_tabpage(slot.win) == vim.api.nvim_get_current_tabpage() then
      vim.api.nvim_win_close(slot.win, true)
      slot.win = nil
      M.refresh_buffers()
      return
    end
  end

  if force_restart and slot.job_id and job_is_running(slot.job_id) then
    pcall(vim.fn.jobstop, slot.job_id)
  end

  local cols = math.max(vim.o.columns or 120, 60)
  local ratio = M.config.split_width or 0.38
  local split_cols = math.max(36, math.floor(cols * ratio))

  -- Reuse live terminal buffer if still running so multi-turn chat history persists across toggles!
  if
    not force_restart
    and slot.buf
    and vim.api.nvim_buf_is_valid(slot.buf)
    and job_is_running(slot.job_id)
  then
    vim.cmd('botright vertical sbuffer ' .. tostring(slot.buf))
    slot.win = vim.api.nvim_get_current_win()
    vim.api.nvim_win_set_width(slot.win, split_cols)
    vim.cmd('startinsert')
    return
  end

  vim.cmd('botright vnew')
  local win = vim.api.nvim_get_current_win()
  local buf = vim.api.nvim_get_current_buf()
  vim.api.nvim_win_set_width(win, split_cols)
  vim.bo[buf].bufhidden = 'hide'
  vim.bo[buf].swapfile = false
  vim.wo[win].number = false
  vim.wo[win].relativenumber = false
  vim.wo[win].signcolumn = 'no'

  local job_id = vim.fn.jobstart(argv, {
    term = true,
    cwd = root,
    on_exit = vim.schedule_wrap(function()
      M.refresh_buffers()
    end),
  })

  if job_id <= 0 then
    vim.notify(string.format('[Galt] Failed to launch %s (%s)', title, tostring(argv[1])), vim.log.levels.ERROR)
    return
  end

  pcall(vim.api.nvim_buf_set_name, buf, string.format('term://galt/%s/%d', slot_key, job_id))

  -- Convenient terminal-mode window navigation + checktime sync when hopping back to code buffers.
  vim.keymap.set('t', '<C-w>h', [[<C-\><C-n><Cmd>silent! checktime<CR><C-w>h]], {
    buffer = buf,
    silent = true,
    desc = 'Return to left code pane & reload edits',
  })

  slot.buf = buf
  slot.win = win
  slot.job_id = job_id
  vim.cmd('startinsert')
end

-- `:GaltChat[!]` (`<leader>ac` in Normal mode)
function M.chat(cmd_opts)
  cmd_opts = cmd_opts or {}
  local bufnr = vim.api.nvim_get_current_buf()
  local root = M.detect_root(bufnr)
  local tag = M.detect_tag(bufnr)
  local bin = M.resolve_bin()

  if vim.fn.executable(bin) ~= 1 then
    vim.notify(string.format('[Galt] Binary not executable: %s', bin), vim.log.levels.ERROR)
    return
  end

  local argv = { bin, 'chat', '--work-dir', root, '--tag', tag }
  append_global_flags(argv)
  append_cartridges_flag(argv)
  append_provider_routing_flags(argv)
  if M.config.prune_budget and M.config.prune_budget > 0 then
    table.insert(argv, '--prune-budget')
    table.insert(argv, tostring(M.config.prune_budget))
  end
  if M.config.verify then
    table.insert(argv, '--verify')
    if M.config.sandbox and M.config.sandbox ~= '' then
      table.insert(argv, '--sandbox')
      table.insert(argv, M.config.sandbox)
    end
  end
  if M.config.shell and M.config.shell ~= '' and M.config.shell ~= 'off' then
    table.insert(argv, '--shell')
    table.insert(argv, M.config.shell)
  end
  if M.config.review and M.config.review ~= '' and M.config.review ~= 'off' then
    table.insert(argv, '--review')
    table.insert(argv, M.config.review)
  end

  toggle_right_terminal('chat', argv, root, 'GaltChat', cmd_opts.bang == true)
end

-- `:GaltOpenCode[!]` (`<leader>ao` in Normal mode)
function M.opencode(cmd_opts)
  cmd_opts = cmd_opts or {}
  local bufnr = vim.api.nvim_get_current_buf()
  local root = M.detect_root(bufnr)
  local launcher = M.config.opencode_launcher or default_opencode_launcher()

  local argv
  if vim.fn.executable(launcher) == 1 then
    argv = { launcher }
  elseif vim.fn.filereadable(launcher) == 1 then
    argv = { 'bash', launcher }
  elseif vim.fn.executable('opencode') == 1 then
    argv = { 'opencode' }
  else
    vim.notify(
      string.format('[Galt] OpenCode launcher not found at %s and `opencode` is not on $PATH.', tostring(launcher)),
      vim.log.levels.ERROR
    )
    return
  end

  toggle_right_terminal('opencode', argv, root, 'GaltOpenCode', cmd_opts.bang == true)
end

-- `:GaltProvider [mode]` (`<leader>ap` in Normal mode)
function M.select_provider(cmd_opts)
  cmd_opts = cmd_opts or {}
  local direct = vim.trim(cmd_opts.args or '')
  if direct ~= '' then
    M.config.provider = direct
    if direct == 'auto_no_shield' or direct == 'auto-no-shield' then
      M.config.no_shield = true
    elseif direct == 'auto' or direct == 'metered' or direct == 'openrouter' then
      M.config.no_shield = false
    end
    vim.notify(
      string.format('[Galt] Active routing provider set to: %s (quota_shield=%s; use /provider in open chat or :GaltChat! to restart split)', direct, is_no_shield_active() and 'bypassed' or 'on'),
      vim.log.levels.INFO
    )
    return
  end

  vim.ui.select(PROVIDER_CHOICES, {
    prompt = string.format('[Galt] Select Routing Mode (current: %s, shield=%s):', M.config.provider, is_no_shield_active() and 'bypassed' or 'on'),
    format_item = function(item)
      local mark = (item.id == M.config.provider) and '* ' or '  '
      return mark .. item.label
    end,
  }, function(choice)
    if not choice then
      return
    end
    M.config.provider = choice.id
    if choice.id == 'auto_no_shield' then
      M.config.no_shield = true
    elseif choice.id == 'auto' or choice.id == 'metered' then
      M.config.no_shield = false
    end
    vim.notify(
      string.format('[Galt] Active routing mode -> %s (use /provider in open chat or :GaltChat! to restart split)', choice.label),
      vim.log.levels.INFO
    )
  end)
end

-- `:GaltShield [on|off|toggle|status]` — Per-session OpenRouter Quota-Shield toggle.
function M.toggle_shield(cmd_opts)
  cmd_opts = cmd_opts or {}
  local arg = vim.trim(cmd_opts.args or ''):lower()

  if arg == 'status' then
    vim.notify(
      string.format(
        '[Galt] OpenRouter Quota-Shield: %s (provider=%s)',
        is_no_shield_active() and 'BYPASSED (Local $0 -> Frontier CLI)' or 'ON (Local $0 -> OpenRouter -> Frontier CLI)',
        tostring(M.config.provider)
      ),
      vim.log.levels.INFO
    )
    return
  end

  local bypass
  if arg == '' or arg == 'toggle' then
    bypass = not is_no_shield_active()
  elseif arg == 'off' or arg == 'bypass' or arg == 'false' then
    bypass = true
  elseif arg == 'on' or arg == 'true' then
    bypass = false
  else
    vim.notify('[Galt] Invalid :GaltShield argument (expected: on, off, toggle, or status)', vim.log.levels.ERROR)
    return
  end

  M.config.no_shield = bypass
  if bypass then
    if M.config.provider == 'metered' or M.config.provider == 'openrouter' then
      M.config.provider = 'auto_no_shield'
    elseif M.config.provider == 'auto' then
      M.config.provider = 'auto_no_shield'
    end
  else
    if M.config.provider == 'auto_no_shield' or M.config.provider == 'auto-no-shield' then
      M.config.provider = 'auto'
    end
  end

  vim.notify(
    string.format(
      '[Galt] OpenRouter Quota-Shield -> %s (provider=%s)',
      bypass and 'BYPASSED for this session (Local $0 -> Frontier CLI)' or 'ON for this session (Local $0 -> OpenRouter -> Frontier CLI)',
      tostring(M.config.provider)
    ),
    vim.log.levels.INFO
  )
end

-- `:GaltSandbox [none|docker|podman]` (`<leader>aS` in Normal mode)
function M.select_sandbox(cmd_opts)
  cmd_opts = cmd_opts or {}
  local direct = vim.trim(cmd_opts.args or '')
  if direct ~= '' then
    if direct ~= 'none' and direct ~= 'docker' and direct ~= 'podman' then
      vim.notify('[Galt] Invalid sandbox (expected: none, docker, or podman)', vim.log.levels.ERROR)
      return
    end
    M.config.sandbox = direct
    vim.notify(string.format('[Galt] Verification sandbox set to: %s', direct), vim.log.levels.INFO)
    return
  end

  vim.ui.select(SANDBOX_CHOICES, {
    prompt = string.format('[Galt] Select Verification Sandbox (current: %s):', M.config.sandbox),
    format_item = function(item)
      local mark = (item.id == M.config.sandbox) and '* ' or '  '
      return mark .. item.label
    end,
  }, function(choice)
    if not choice then
      return
    end
    M.config.sandbox = choice.id
    vim.notify(string.format('[Galt] Verification sandbox -> %s', choice.id), vim.log.levels.INFO)
  end)
end

-- `:GaltShell [off|sandbox|prompt]` (`<leader>ax` in Normal mode)
function M.select_shell(cmd_opts)
  cmd_opts = cmd_opts or {}
  local direct = vim.trim(cmd_opts.args or ''):lower()
  if direct ~= '' then
    if direct ~= 'off' and direct ~= 'sandbox' and direct ~= 'prompt' and direct ~= 'auto' then
      vim.notify('[Galt] Invalid shell mode (expected: off, sandbox, prompt, or auto)', vim.log.levels.ERROR)
      return
    end
    M.config.shell = direct
    vim.notify(
      string.format(
        '[Galt] Two-Tier /shell mode set to: %s (use /shell %s in open chat or :GaltChat! to restart split)',
        direct,
        direct
      ),
      vim.log.levels.INFO
    )
    return
  end

  vim.ui.select(SHELL_CHOICES, {
    prompt = string.format('[Galt] Select Two-Tier Command Mode (current: %s):', M.config.shell or 'off'),
    format_item = function(item)
      local mark = (item.id == (M.config.shell or 'off')) and '* ' or '  '
      return mark .. item.label
    end,
  }, function(choice)
    if not choice then
      return
    end
    M.config.shell = choice.id
    vim.notify(
      string.format(
        '[Galt] Two-Tier /shell mode -> %s (use /shell %s in open chat or :GaltChat! to restart split)',
        choice.id,
        choice.id
      ),
      vim.log.levels.INFO
    )
  end)
end

-- `:GaltReview [off|tier-up|local|local:<model>|metered|architect]` (`<leader>ar` in Normal mode)
function M.select_review(cmd_opts)
  cmd_opts = cmd_opts or {}
  local direct = vim.trim(cmd_opts.args or '')
  if direct ~= '' then
    M.config.review = direct
    vim.notify(
      string.format(
        '[Galt] 3-verdict peer review mode set to: %s (use /review in open chat or :GaltChat! to restart split)',
        direct
      ),
      vim.log.levels.INFO
    )
    return
  end

  vim.ui.select(REVIEW_CHOICES, {
    prompt = string.format('[Galt] Select 3-Verdict Peer Review Mode (current: %s):', M.config.review or 'off'),
    format_item = function(item)
      local mark = (item.id == (M.config.review or 'off')) and '* ' or '  '
      return mark .. item.label
    end,
  }, function(choice)
    if not choice then
      return
    end
    M.config.review = choice.id
    vim.notify(
      string.format(
        '[Galt] 3-verdict peer review mode -> %s (use /review in open chat or :GaltChat! to restart split)',
        choice.id
      ),
      vim.log.levels.INFO
    )
  end)
end

-- `:GaltSearch [query]` (`<leader>as` in Normal mode)
function M.search(cmd_opts)
  cmd_opts = cmd_opts or {}
  local bufnr = vim.api.nvim_get_current_buf()
  local root = M.detect_root(bufnr)
  local tag = M.detect_tag(bufnr)
  local inline_query = vim.trim(cmd_opts.args or '')

  local dispatch = function(query)
    local q = vim.trim(query or '')
    if q == '' then
      return
    end
    local argv = { M.resolve_bin(), 'cache', 'search', q, '--tag', tag }
    append_global_flags(argv)
    M.run_async(argv, {
      cwd = root,
      title = string.format('GaltSearch (%s: %s)', tag, q),
      banner = string.format('[Galt] Searching hybrid FTS5 + sqlite-vec cache (%s): %s ...', tag, q),
    })
  end

  if inline_query ~= '' then
    dispatch(inline_query)
    return
  end

  -- Default search query to word under cursor if non-empty.
  local cword = vim.fn.expand('<cword>')
  vim.ui.input({
    prompt = string.format('[GaltSearch | %s] Recipe query: ', tag),
    default = cword or '',
  }, dispatch)
end

-- `:GaltPrune [query]` (`<leader>aP` in Normal mode)
function M.prune(cmd_opts)
  cmd_opts = cmd_opts or {}
  local bufnr = vim.api.nvim_get_current_buf()
  local root = M.detect_root(bufnr)
  local query = vim.trim(cmd_opts.args or '')
  local rel = buffer_relpath(bufnr, root)

  local argv = {
    M.resolve_bin(),
    'prune',
    '--work-dir',
    root,
    '--budget',
    tostring(M.config.prune_budget or 4096),
  }
  append_global_flags(argv)

  if rel and rel ~= '' then
    table.insert(argv, '--target')
    table.insert(argv, rel)
  end
  if query ~= '' then
    table.insert(argv, '--prompt')
    table.insert(argv, query)
  end
  local model = vim.trim(M.config.model or '')
  if model ~= '' then
    table.insert(argv, '--model')
    table.insert(argv, model)
  end

  M.run_async(argv, {
    cwd = root,
    title = string.format('GaltPrune (%s, budget=%d)', vim.fs.basename(root), M.config.prune_budget or 4096),
    banner = string.format('[Galt] Skeletonizing AST & diff slices in %s ...', root),
  })
end

-- `:GaltProviders` / `:GaltStatus` (`<leader>ai` in Normal mode)
function M.providers()
  local root = M.detect_root(0)
  local argv = { M.resolve_bin(), 'providers', 'list' }
  append_global_flags(argv)

  M.run_async(argv, {
    cwd = root,
    title = 'Galt Providers & Quota-Shield Status',
    banner = '[Galt] Querying live provider eligibility & monthly cap headroom ...',
  })
end

-- Parse a SemVer 2.0.0 string (`[v]MAJOR.MINOR.PATCH[-PRERELEASE][+BUILD]`).
function M._parse_semver(raw)
  if type(raw) ~= 'string' then
    return nil
  end
  local s = vim.trim(raw):gsub('^[vV]', '')
  local build = nil
  local plus_idx = s:find('+', 1, true)
  if plus_idx then
    build = s:sub(plus_idx + 1)
    s = s:sub(1, plus_idx - 1)
    if build == '' then
      return nil
    end
  end
  local prerelease = nil
  local dash_idx = s:find('-', 1, true)
  if dash_idx then
    prerelease = s:sub(dash_idx + 1)
    s = s:sub(1, dash_idx - 1)
    if prerelease == '' then
      return nil
    end
  end
  local maj, min, pat = s:match('^(%d+)%.(%d+)%.(%d+)$')
  if not maj then
    return nil
  end
  return {
    major = tonumber(maj),
    minor = tonumber(min),
    patch = tonumber(pat),
    prerelease = prerelease,
    build = build,
  }
end

-- Compare two SemVer 2.0.0 strings (-1 if a < b, 0 if equal precedence, 1 if a > b, nil if invalid).
function M._compare_semver(a_raw, b_raw)
  local a = M._parse_semver(a_raw)
  local b = M._parse_semver(b_raw)
  if not a or not b then
    return nil
  end
  if a.major ~= b.major then
    return (a.major < b.major) and -1 or 1
  end
  if a.minor ~= b.minor then
    return (a.minor < b.minor) and -1 or 1
  end
  if a.patch ~= b.patch then
    return (a.patch < b.patch) and -1 or 1
  end
  if not a.prerelease and not b.prerelease then
    return 0
  end
  if not a.prerelease then
    return 1
  end
  if not b.prerelease then
    return -1
  end
  local a_parts = vim.split(a.prerelease, '.', { plain = true })
  local b_parts = vim.split(b.prerelease, '.', { plain = true })
  local limit = math.min(#a_parts, #b_parts)
  for i = 1, limit do
    local ap, bp = a_parts[i], b_parts[i]
    if ap ~= bp then
      local a_num = ap:match('^%d+$') and tonumber(ap) or nil
      local b_num = bp:match('^%d+$') and tonumber(bp) or nil
      if a_num and b_num then
        if a_num ~= b_num then
          return (a_num < b_num) and -1 or 1
        end
      elseif a_num and not b_num then
        return -1
      elseif not a_num and b_num then
        return 1
      else
        return (ap < bp) and -1 or 1
      end
    end
  end
  if #a_parts == #b_parts then
    return 0
  end
  return (#a_parts < #b_parts) and -1 or 1
end

-- Check CLI SemVer against M.MIN_CLI_VERSION, distinguishing hard floor mismatches from same-core dev prereleases.
function M._check_cli_version_floor(cli_ver, min_ver)
  local floor = min_ver or M.MIN_CLI_VERSION
  local cmp = M._compare_semver(cli_ver, floor)
  if cmp == nil then
    return {
      ok = false,
      status = 'INVALID_SEMVER',
      message = string.format('Unable to parse CLI SemVer %q (plugin requires >= %s)', tostring(cli_ver), tostring(floor)),
    }
  end
  if cmp >= 0 then
    return {
      ok = true,
      status = 'OK',
      message = string.format('Compatible (CLI %s >= required %s)', cli_ver, floor),
    }
  end
  local a = M._parse_semver(cli_ver)
  local b = M._parse_semver(floor)
  if a and b and a.prerelease and a.major == b.major and a.minor == b.minor and a.patch == b.patch then
    return {
      ok = true,
      prerelease_notice = true,
      status = 'PRERELEASE_DOGFOOD',
      message = string.format(
        'Prerelease dogfood build (%s shares %d.%d.%d core with required %s floor)',
        cli_ver,
        a.major,
        a.minor,
        a.patch,
        floor
      ),
    }
  end
  return {
    ok = false,
    status = 'FLOOR_MISMATCH',
    message = string.format('FLOOR MISMATCH: CLI %s is older than galt.nvim minimum %s — upgrade galt', cli_ver, floor),
  }
end

-- `:GaltVersion` — inspect both `galt.nvim` Lua plugin version and `galt version --json` CLI metadata.
function M.version()
  local bin = M.resolve_bin()
  local argv = { bin, 'version', '--json' }
  if M.config and type(M.config.config_dir) == 'string' and vim.trim(M.config.config_dir) ~= '' then
    table.insert(argv, '--config-dir')
    table.insert(argv, vim.trim(M.config.config_dir))
  end
  local root = M.detect_root(0)

  return vim.system(
    argv,
    { cwd = root, text = true },
    vim.schedule_wrap(function(res)
      if res.code ~= 0 then
        local err_msg = vim.trim((res.stderr and res.stderr ~= '' and res.stderr) or (res.stdout or ''))
        local lines = {
          '# Galt Version — CLI Error',
          '',
          string.format('- **galt.nvim Plugin:** `v%s` (min CLI `>= %s`)', M.PLUGIN_VERSION, M.MIN_CLI_VERSION),
          string.format('- **Resolved Binary:** `%s` (exit `%d`)', bin, res.code),
          '',
          '```text',
          err_msg ~= '' and err_msg or 'Failed to execute `galt version --json`',
          '```',
        }
        M.open_float(lines, { title = 'GaltVersion [CLI ERROR]' })
        vim.notify(string.format('[Galt] :GaltVersion failed (exit %d): %s', res.code, err_msg), vim.log.levels.ERROR)
        return
      end

      local ok, data = pcall(vim.json.decode, res.stdout or '')
      if not ok or type(data) ~= 'table' then
        vim.notify('[Galt] Failed to parse `galt version --json` output', vim.log.levels.ERROR)
        return
      end

      local cli_ver = tostring(data.version or 'unknown')
      local floor = M._check_cli_version_floor(cli_ver, M.MIN_CLI_VERSION)
      local api_vers = type(data.supported_cartridge_api_versions) == 'table'
          and table.concat(data.supported_cartridge_api_versions, ', ')
        or 'unknown'
      local env_vers = type(data.supported_envelope_versions) == 'table'
          and table.concat(data.supported_envelope_versions, ', ')
        or 'unknown'
      local sq = type(data.sqlite_engine) == 'table' and data.sqlite_engine or {}
      local db_ver_str = (data.db_schema_version ~= nil and data.db_schema_version ~= vim.NIL)
          and ('v' .. tostring(data.db_schema_version))
        or 'n/a'
      local db_status = tostring(data.db_status or 'unknown')

      local lines = {
        string.format('# Galt Version & Compatibility — %s', floor.status),
        '',
        string.format('- **galt.nvim Plugin:** `%s` (min CLI floor: `%s`)', M.PLUGIN_VERSION, M.MIN_CLI_VERSION),
        string.format('- **galt CLI Binary:** `%s` (`%s`)', cli_ver, bin),
        string.format('- **Compatibility:** %s', floor.message),
        string.format(
          '- **Build Provenance:** commit `%s` (`%s`), built `%s` (`%s`), `%s` `%s` (`cgo=%s`)',
          tostring(data.commit or 'unknown'),
          tostring(data.git_tree_state or 'unknown'),
          tostring(data.build_date or 'unknown'),
          tostring(data.build_source or 'unknown'),
          tostring(data.go_version or 'unknown'),
          tostring(data.platform or 'unknown'),
          tostring(data.cgo_enabled)
        ),
        string.format('- **Cartridge API / Envelopes:** `%s` (`%s`)', api_vers, env_vers),
        string.format('- **MCP Protocol:** `%s`', tostring(data.mcp_protocol_version or 'unknown')),
        string.format(
          '- **SQLite Engine:** `%s` (`sqlite-vec %s`, `fts5=%s`, `wasm_zero_cgo=%s`)',
          tostring(sq.version or 'unknown'),
          tostring(sq.sqlite_vec_version or 'unknown'),
          tostring(sq.fts5),
          tostring(sq.wasm_zero_cgo)
        ),
        string.format(
          '- **Store DB:** `%s` (`status=%s`, `schema=%s`, `binary_supports=v%s`)',
          tostring(data.store_db_path or 'unknown'),
          db_status,
          db_ver_str,
          tostring(data.binary_schema_version or '?')
        ),
      }
      if db_status == 'forward_skew' then
        table.insert(lines, '')
        table.insert(
          lines,
          '> **WARNING:** `store.db` schema is newer than this `galt` binary (`forward_skew`). Upgrade `galt` before running tasks.'
        )
      end

      M.open_float(lines, { title = string.format('GaltVersion [%s]', floor.status) })
      local lvl = (not floor.ok or db_status == 'forward_skew') and vim.log.levels.WARN or vim.log.levels.INFO
      vim.notify(
        string.format(
          '[Galt] galt.nvim %s | galt CLI %s (%s) | DB %s (%s)',
          M.PLUGIN_VERSION,
          cli_ver,
          floor.status,
          db_status,
          db_ver_str
        ),
        lvl
      )
    end)
  )
end

-- `:GaltUndo [--list | <checkpoint_id>]` (`<leader>au` in Normal mode; `!` adds `--force`)
function M.undo(opts)
  opts = opts or {}
  local root = M.detect_root(0)
  local raw = vim.trim(opts.args or '')
  local argv = { M.resolve_bin(), 'undo', '--work-dir', root }
  append_global_flags(argv)
  if opts.bang then
    table.insert(argv, '--force')
  end
  if raw == '--list' or raw == 'list' then
    table.insert(argv, '--list')
  elseif raw ~= '' then
    table.insert(argv, '--id')
    table.insert(argv, raw)
  end

  M.run_async(argv, {
    cwd = root,
    title = 'Galt Filesystem Checkpoint Rollback (undo)',
    banner = '[Galt] Running filesystem checkpoint undo ...',
  })
end

-- `:GaltVerify [optional fix prompt]` (`<leader>av` in Normal mode)
-- Without args/bang: runs side-effect-free Cartridge routing + provenance dry-run check.
-- With `!` (`:GaltVerify!`) or a prompt: runs the Cartridge specialist with `--verify` to diagnose/fix.
function M.verify(cmd_opts)
  cmd_opts = cmd_opts or {}
  local bufnr = vim.api.nvim_get_current_buf()
  if vim.bo[bufnr].modified and vim.bo[bufnr].buftype == '' and vim.api.nvim_buf_get_name(bufnr) ~= '' then
    vim.cmd('silent! write')
  end

  local root = M.detect_root(bufnr)
  local tag = M.detect_tag(bufnr)
  local rel = buffer_relpath(bufnr, root) or vim.fs.basename(root)
  local user_prompt = vim.trim(cmd_opts.args or '')
  local is_live_fix = (cmd_opts.bang == true) or (user_prompt ~= '')

  local prompt = user_prompt ~= '' and user_prompt
    or (
      is_live_fix
        and string.format('Run verification checks for %s and fix any compile, lint, or test failures.', rel)
      or string.format('Verify Cartridge routing, GGUF adapter integrity, hybrid cache hits, and clean-room provenance for %s', rel)
    )

  local argv = M._build_run_argv({
    tag = tag,
    work_dir = root,
    prune_budget = is_live_fix and M.config.prune_budget or 0,
    agent = is_live_fix,
    verify = true,
    dry_run = not is_live_fix,
    prompt = prompt,
  })

  if is_live_fix then
    M._state.last_task = {
      tag = tag,
      work_dir = root,
      prompt = prompt,
      raw_user_prompt = prompt,
      rel_file = rel,
      full_path = vim.api.nvim_buf_get_name(bufnr) or '',
      bufnr = bufnr,
      title = string.format('GaltVerify! Fix (%s %s)', tag, rel),
      provider_used = tostring(M.config.provider),
    }
  end

  M.run_async(argv, {
    cwd = root,
    title = is_live_fix and string.format('GaltVerify! Fix (%s)', tag)
      or string.format('GaltVerify Dry-Run (%s)', tag),
    banner = is_live_fix and string.format('[Galt] Running %s specialist + verification gate in %s ...', tag, root)
      or string.format('[Galt] Verifying %s Cartridge routing & provenance in %s ...', tag, root),
  })
end

-- Register all `:Galt*` Ex commands (safe to call multiple times).
function M.register_commands()
  local cmd = vim.api.nvim_create_user_command

  cmd('GaltEdit', function(opts)
    M.edit(opts)
  end, {
    nargs = '*',
    range = true,
    desc = 'Galt: Edit current file or visual selection with Cartridge specialist',
  })

  cmd('GaltEscalate', function(opts)
    M.escalate(opts)
  end, {
    nargs = '*',
    range = true,
    desc = 'Galt: Escalate last undesirable edit/verify task directly to Frontier Architect',
  })

  cmd('GaltNew', function(opts)
    M.new_project(opts)
  end, {
    nargs = '*',
    complete = 'dir',
    desc = 'Galt: Create a new standalone project via 3-step Cartridge wizard',
  })

  cmd('GaltBatch', function(opts)
    M.batch(opts)
  end, {
    nargs = '*',
    desc = 'Galt: Decompose & execute multi-file goal via 3-Tier DAG Batcher',
  })

  cmd('GaltChat', function(opts)
    M.chat(opts)
  end, {
    bang = true,
    desc = 'Galt: Toggle right-hand `galt chat` REPL split (! to restart session)',
  })

  cmd('GaltOpenCode', function(opts)
    M.opencode(opts)
  end, {
    bang = true,
    desc = 'Galt: Toggle right-hand OpenCode split wired to Galt MCP (! to restart)',
  })

  cmd('GaltProvider', function(opts)
    M.select_provider(opts)
  end, {
    nargs = '?',
    complete = function()
      return {
        'auto',
        'auto_no_shield',
        'local_only',
        'ollama_local',
        'galtforge_local',
        'insightforge_local',
        'metered',
        'architect',
        'openrouter',
        'claude_cli',
        'cursor_agent',
        'google_agy',
      }
    end,
    desc = 'Galt: Switch 4-Tier Quota-Shield routing mode',
  })

  cmd('GaltShield', function(opts)
    M.toggle_shield(opts)
  end, {
    nargs = '?',
    complete = function()
      return { 'on', 'off', 'toggle', 'status' }
    end,
    desc = 'Galt: Toggle per-session OpenRouter Quota-Shield (off = Local $0 -> Frontier CLI)',
  })

  cmd('GaltSandbox', function(opts)
    M.select_sandbox(opts)
  end, {
    nargs = '?',
    complete = function()
      return { 'none', 'docker', 'podman' }
    end,
    desc = 'Galt: Switch deterministic verification sandbox (none|docker|podman)',
  })

  cmd('GaltShell', function(opts)
    M.select_shell(opts)
  end, {
    nargs = '?',
    complete = function()
      return { 'off', 'sandbox', 'prompt', 'auto' }
    end,
    desc = 'Galt: Switch Two-Tier command execution mode (off|sandbox|prompt|auto)',
  })

  cmd('GaltReview', function(opts)
    M.select_review(opts)
  end, {
    nargs = '?',
    complete = function()
      return { 'off', 'tier-up', 'local', 'local:gemma4:26b', 'local:qwen3.6:35b', 'metered', 'architect' }
    end,
    desc = 'Galt: Configure 3-verdict post-turn peer review (PASS | REVISE | ESCALATE)',
  })

  cmd('GaltSearch', function(opts)
    M.search(opts)
  end, {
    nargs = '*',
    desc = 'Galt: Search hybrid FTS5 + sqlite-vec clean-room recipe cache',
  })

  cmd('GaltVerify', function(opts)
    M.verify(opts)
  end, {
    nargs = '*',
    bang = true,
    desc = 'Galt: Preview Cartridge routing/provenance (! or prompt to run live fix + verify)',
  })

  cmd('GaltPrune', function(opts)
    M.prune(opts)
  end, {
    nargs = '*',
    desc = 'Galt: Preview deterministic AST & git-diff context skeletonizer',
  })

  cmd('GaltProviders', function()
    M.providers()
  end, {
    desc = 'Galt: Display provider eligibility, expiry & monthly spend status',
  })

  cmd('GaltStatus', function()
    M.providers()
  end, {
    desc = 'Galt: Alias for :GaltProviders',
  })

  cmd('GaltVersion', function()
    M.version()
  end, {
    desc = 'Galt: Display galt.nvim plugin version, galt CLI version & compatibility report',
  })

  cmd('GaltLast', function()
    M.show_last()
  end, {
    desc = 'Galt: Reopen the last floating Galt execution report',
  })

  cmd('GaltUndo', function(opts)
    M.undo(opts)
  end, {
    nargs = '*',
    bang = true,
    desc = 'Galt: Filesystem-only Shadow checkpoint rollback (--list, <id>, or ! for --force)',
  })

  M._state.commands_registered = true
end

-- Register Kickstart.nvim `<leader>a` keymaps & optional `which-key.nvim` v3 group.
function M.register_keymaps()
  local map = vim.keymap.set

  map({ 'n', 'x' }, '<leader>ae', function()
    M.edit({})
  end, { desc = '[G]alt: [E]dit file or visual selection' })

  map({ 'n', 'x' }, '<leader>aE', function()
    M.escalate({})
  end, { desc = '[G]alt: [E]scalate last task to Frontier Architect' })

  map('n', '<leader>an', function()
    M.new_project({})
  end, { desc = '[G]alt: [N]ew project wizard' })

  map('n', '<leader>ab', function()
    M.batch({})
  end, { desc = '[G]alt: [B]atch multi-file DAG goal' })

  map('n', '<leader>ac', function()
    M.chat({})
  end, { desc = '[G]alt: Toggle [C]hat REPL split' })

  map('n', '<leader>ao', function()
    M.opencode({})
  end, { desc = '[G]alt: Toggle [O]penCode MCP split' })

  map('n', '<leader>ap', function()
    M.select_provider({})
  end, { desc = '[G]alt: Select [P]rovider / Quota-Shield tier' })

  map('n', '<leader>aS', function()
    M.select_sandbox({})
  end, { desc = '[G]alt: Select verification [S]andbox' })

  map('n', '<leader>ax', function()
    M.select_shell({})
  end, { desc = '[G]alt: Select command e[X]ecution mode (/shell)' })

  map('n', '<leader>ar', function()
    M.select_review({})
  end, { desc = '[G]alt: Select 3-verdict peer [R]eview mode' })

  map('n', '<leader>as', function()
    M.search({})
  end, { desc = '[G]alt: [s]earch hybrid recipe cache' })

  map('n', '<leader>av', function()
    M.verify({})
  end, { desc = '[G]alt: [V]erify Cartridge routing & provenance' })

  map('n', '<leader>aP', function()
    M.prune({})
  end, { desc = '[G]alt: Preview AST context [P]runer' })

  map('n', '<leader>ai', function()
    M.providers()
  end, { desc = '[G]alt: Provider [I]nfo & budget status' })

  map('n', '<leader>al', function()
    M.show_last()
  end, { desc = '[G]alt: Reopen [L]ast floating report' })

  map('n', '<leader>au', function()
    M.undo({})
  end, { desc = '[G]alt: [U]ndo latest Shadow filesystem checkpoint' })

  -- Optional Kickstart.nvim `which-key.nvim` v3 (`wk.add`) / v2 (`wk.register`) group label.
  pcall(function()
    local wk = require('which-key')
    if type(wk.add) == 'function' then
      wk.add({
        { '<leader>a', group = '[G]alt', mode = { 'n', 'x' } },
      })
    elseif type(wk.register) == 'function' then
      wk.register({ ['<leader>a'] = { name = '[G]alt', _ = 'which_key_ignore' } })
    end
  end)
end

-- Configure Galt plugin, buffer auto-reload hooks, Ex commands, and `<leader>a` keymaps.
---@param opts? table
function M.setup(opts)
  M.config = vim.tbl_deep_extend('force', build_defaults(), opts or {})
  vim.o.autoread = true

  local augroup = vim.api.nvim_create_augroup('galt_nvim_autoread', { clear = true })
  vim.api.nvim_create_autocmd({ 'FocusGained', 'BufEnter', 'TermLeave', 'TermClose' }, {
    group = augroup,
    callback = function()
      M.refresh_buffers()
    end,
    desc = 'Auto-reload buffers edited by Galt CLI / Chat / OpenCode splits',
  })

  M.register_commands()
  if M.config.register_keymaps ~= false then
    M.register_keymaps()
  end
  return M
end

return M
