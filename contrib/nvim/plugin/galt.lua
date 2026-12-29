-- Auto-loaded Neovim plugin entrypoint for Galt (contrib/nvim/plugin/galt.lua).
-- Guards against duplicate sourcing and registers `:Galt*` user commands once;
-- `<leader>a` keymaps and custom options are configured via `require('galt').setup(opts)`.

if vim.g.loaded_galt_nvim == 1 then
  return
end
vim.g.loaded_galt_nvim = 1

if vim.fn.has('nvim-0.10') ~= 1 then
  vim.notify('[Galt] Neovim 0.10+ is required for async `vim.system` and `vim.fs.root`.', vim.log.levels.WARN)
  return
end

require('galt').register_commands()
