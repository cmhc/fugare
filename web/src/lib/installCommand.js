// Shell quoting and the one-line agent install command shown after creating a token.

/** Quote one value for a POSIX shell command. */
export function shellQuote(value) {
  return `'${String(value == null ? '' : value).replace(/'/g, "'\\''")}'`;
}

/**
 * Build the one-line install command shown after creating an enrollment token.
 */
export function buildInstallCommand({ install_script_url, center_url, token } = {}) {
  const centerUrl = center_url == null ? '' : String(center_url);
  const scriptUrl =
    install_script_url != null && String(install_script_url) !== ''
      ? String(install_script_url)
      : centerUrl
        ? `${centerUrl.replace(/\/+$/, '')}/install.sh`
        : '';
  return `curl -fsSL ${shellQuote(scriptUrl)} | sudo sh -s -- --center-url ${shellQuote(centerUrl)} --token ${shellQuote(token)}`;
}

