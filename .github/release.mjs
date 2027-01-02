// Run from the checkout, with this file copied next to the release tool dependencies.
import { execFileSync } from 'node:child_process';
import { appendFileSync, existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { analyzeCommits } from '@semantic-release/commit-analyzer';
import { generateNotes } from '@semantic-release/release-notes-generator';
import semver from 'semver';

const git = (...args) => execFileSync('git', args, { encoding: 'utf8' }).trim();
const { GITHUB_REPOSITORY, GITHUB_SHA, GITHUB_OUTPUT, GITHUB_STEP_SUMMARY,
  RUNNER_TEMP, REQUESTED_VERSION, PUBLISH } = process.env;
if (process.env.GITHUB_EVENT_NAME !== 'workflow_dispatch' || process.env.GITHUB_REF !== 'refs/heads/main'
    || git('rev-parse', 'HEAD') !== GITHUB_SHA) throw Error('Dispatch on main at the checked out SHA');
const version = execFileSync('python3', ['-I', '.github/versions.py'], { encoding: 'utf8' }).trim();
if (semver.valid(version) !== version) throw Error('Invalid source version');
const tags = git('tag', '--merged', 'HEAD', '--list', 'v*').split('\n')
  .filter(tag => semver.valid(tag) && !semver.prerelease(tag)).sort(semver.rcompare);
const last = tags[0];
const records = git('log', '--no-merges', '-z', '--format=%H%x00%B', last ? last + '..HEAD' : 'HEAD').split('\0');
const commits = [];
for (let i = 0; i + 1 < records.length; i += 2) commits.push({ hash: records[i], message: records[i+1] });
const context = {
  cwd: process.cwd(), commits, logger: { log() {} },
  options: { repositoryUrl: 'https://github.com/' + GITHUB_REPOSITORY },
  lastRelease: last ? { version: semver.clean(last), gitTag: last } : {},
};
const config = { preset: 'conventionalcommits' };
const bump = await analyzeCommits(last && semver.major(last) === 0
  ? { ...config, releaseRules: [{ breaking: true, release: 'minor' }] } : config, context);
// The stable first version belongs to the project. Later releases follow Conventional Commits.
const target = last ? (bump && semver.inc(last, bump)) : version;
const summary = 'Source ' + version + ' · previous ' + (last || 'none') + ' · proposed ' + (target || 'no release');
console.log(summary);
appendFileSync(GITHUB_STEP_SUMMARY, summary + '\n\n');
if (target) {
  const nextRelease = { version: target, gitTag: 'v' + target, gitHead: GITHUB_SHA };
  const notes = await generateNotes(config, { ...context, nextRelease });
  const changelog = notes.trim() + '\n\nSource commit: ' + GITHUB_SHA + '\n';
  appendFileSync(GITHUB_STEP_SUMMARY, changelog);
  writeFileSync(join(RUNNER_TEMP, 'CHANGELOG.md'), changelog);
}
if (PUBLISH === 'true') {
  if (!target || target !== version || version !== REQUESTED_VERSION || semver.prerelease(version)) {
    throw Error('Review the plan and update all source versions in a PR before dispatching publication');
  }
  if (git('tag', '--list', 'v' + version)) throw Error('Tag already exists. Never move a release tag.');
  // Only Core-distributed plugins opt into catalog-only metadata. Native
  // publishers generate their own descriptor with the verified image digest.
  if (existsSync('.github/catalog.json')) {
    const { name, description, kind, capabilities } = JSON.parse(readFileSync('.github/catalog.json', 'utf8'));
    if (![name, description, kind].every(s => typeof s === 'string' && s.trim())
        || !Array.isArray(capabilities) || !existsSync('README.md') || !existsSync('assets/icon.svg')
        || !/^[0-9a-f]{40}$/.test(GITHUB_SHA)) throw Error('Incomplete Core catalog entry');
    const descriptor = { name, description, kind, capabilities, version,
      sourceRepo: context.options.repositoryUrl, revision: GITHUB_SHA, catalogOnly: true,
      readme: 'README.md', icon: 'assets/icon.svg', binding: 'core-distribution' };
    writeFileSync(join(RUNNER_TEMP, 'tabularium.json'), JSON.stringify(descriptor, null, 2) + '\n');
  }
  appendFileSync(GITHUB_OUTPUT, 'tag=v' + version + '\n');
}
