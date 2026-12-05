#!/usr/bin/env node
/* A local source-input inventory, deliberately not a release attestation. */
import {inspectInputClosure} from '../lib/input_closure.mjs';
try {
  const args = process.argv.slice(2);
  if (args.length !== 4 || args[0] !== '--root' || args[2] !== '--entry') {
    throw Error('usage: node bin/verify-input-closure.mjs --root REPO --entry apps/APP/main.atto');
  }
  process.stdout.write(JSON.stringify(inspectInputClosure({root:args[1],entry:args[3]}),null,2)+'\n');
} catch (error) {
  process.stderr.write('input closure: '+error.message+'\n');
  process.exitCode = 1;
}
