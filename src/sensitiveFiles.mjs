// Files an assistant may not upload unless the user allowed it at startup.
//
// Hidden files and credential files are rarely what someone means by "move my
// files into the vault", and they are what an instruction planted in a file
// name or a document would ask for. The check is by name and place: nothing is
// opened to decide it, so a secret in an ordinary-looking file is not caught.

import { relative, sep } from 'node:path'

import { quote } from './format.mjs'
import { ToolError } from './roots.mjs'

export const ALLOW_SENSITIVE_FLAG = '--allow-sensitive-uploads'

const CREDENTIAL_NAMES = new Set([
  'accesskeys.csv', 'auth.json', 'cookies', 'cookies.sqlite', 'credentials', 'credentials.csv',
  'credentials.json', 'credentials.toml', 'credentials.yaml', 'credentials.yml', 'env', 'htpasswd',
  'key3.db', 'key4.db', 'kubeconfig', 'login data', 'logins.json', 'netrc', '_netrc', 'passwd',
  'secrets.json', 'secrets.toml', 'secrets.yaml', 'secrets.yml', 'shadow', 'wallet.dat', 'web data',
])
const CREDENTIAL_EXTENSIONS =
  /\.(?:agilekeychain|env|jceks|jks|kdbx?|keychain(?:-db)?|keystore|opvault|ovpn|p12|p8|pem|pfx|ppk|tfstate(?:\.backup)?)$/
const CREDENTIAL_PATTERNS = [
  /^id_(?:rsa|dsa|ecdsa|ed25519)(?:_sk)?(?:[._-].*)?$/,
  /^(?:client[_-]?secret|service[_-]?account).*\.json$/,
]
/** ".key" is a private key when small and a Keynote document otherwise. */
const KEY_FILE_MAX_BYTES = 64 * 1024

function reasonFor(root, path, size) {
  const parts = relative(root, path).split(sep)
  if (parts.some((p) => p.startsWith('.'))) return 'hidden, or inside a hidden folder'
  const name = parts.at(-1).toLowerCase()
  if (
    CREDENTIAL_NAMES.has(name) ||
    CREDENTIAL_EXTENSIONS.test(name) ||
    CREDENTIAL_PATTERNS.some((p) => p.test(name)) ||
    (name.endsWith('.key') && size <= KEY_FILE_MAX_BYTES)
  ) {
    return 'named like a file that holds passwords or keys'
  }
  return null
}

/** Throws for a hidden or credential file, judged below the root the user chose. */
export function refuseSensitiveUpload(root, path, size) {
  const reason = reasonFor(root, path, size)
  if (!reason) return
  throw new ToolError(
    'sensitive_file',
    `Refused: ${quote(path)} is ${reason}, so an assistant may not upload it. Nothing was uploaded. ` +
      `Only the user can change this, by starting the server with ${ALLOW_SENSITIVE_FLAG}; they can also ` +
      'upload the file themselves in ShieldFive.',
  )
}
