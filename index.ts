import * as core from '@actions/core';
import * as github from '@actions/github';

import {
  PackageCache,
  BuildTarget,
  Package,
  Snapshot,
  Manifest,
  submitSnapshot
} from '@github/dependency-submission-toolkit';

import ComponentDetection from './componentDetection';
import { retrySnapshotSubmission } from './snapshotSubmission';
import fs from 'fs';
import axios, {isAxiosError} from 'axios'

async function validateSubscription() {
  const eventPath = process.env.GITHUB_EVENT_PATH
  let repoPrivate: boolean | undefined

  if (eventPath && fs.existsSync(eventPath)) {
    const eventData = JSON.parse(fs.readFileSync(eventPath, 'utf8'))
    repoPrivate = eventData?.repository?.private
  }

  const upstream = 'advanced-security/component-detection-dependency-submission-action';
  const action = process.env.GITHUB_ACTION_REPOSITORY;
  const docsUrl = 'https://docs.stepsecurity.io/actions/stepsecurity-maintained-actions';

  core.info('');
  core.info('\u001b[1;36mStepSecurity Maintained Action\u001b[0m');
  core.info(`Secure drop-in replacement for ${upstream}`);
  if (repoPrivate === false) core.info('\u001b[32m\u2713 Free for public repositories\u001b[0m');
  core.info(`\u001b[36mLearn more:\u001b[0m ${docsUrl}`);
  core.info('');

  if (repoPrivate === false) return;

  const serverUrl = process.env.GITHUB_SERVER_URL || 'https://github.com';
  const body: Record<string, string> = { action: action || '' };
  if (serverUrl !== 'https://github.com') body.ghes_server = serverUrl;
  try {
    await axios.post(
      `https://agent.api.stepsecurity.io/v1/github/${process.env.GITHUB_REPOSITORY}/actions/maintained-actions-subscription`,
      body, { timeout: 3000 }
    );
  } catch (error) {
    if (isAxiosError(error) && error.response?.status === 403) {
      core.error(`\u001b[1;31mThis action requires a StepSecurity subscription for private repositories.\u001b[0m`);
      core.error(`\u001b[31mLearn how to enable a subscription: ${docsUrl}\u001b[0m`);
      process.exit(1);
    }
    core.info('Timeout or API not reachable. Continuing to next step.');
  }
}

async function run() {
  await validateSubscription();

  let manifests = await ComponentDetection.scanAndGetManifests(
    core.getInput("filePath")
  );
  if (core.getBooleanInput("fail-on-empty") &&
      !manifests?.some((manifest) => manifest.countDependencies() > 0)) {
    throw new Error("Component Detection found no dependencies to submit.");
  }
  const correlatorInput =
    core.getInput("correlator")?.trim() || github.context.job;

  // Get detector configuration inputs
  const detectorName = core.getInput("detector-name")?.trim();
  const detectorVersion = core.getInput("detector-version")?.trim();
  const detectorUrl = core.getInput("detector-url")?.trim();

  // Validate that if any detector config is provided, all must be provided
  const hasAnyDetectorInput = detectorName || detectorVersion || detectorUrl;
  const hasAllDetectorInputs = detectorName && detectorVersion && detectorUrl;

  if (hasAnyDetectorInput && !hasAllDetectorInputs) {
    core.setFailed(
      "If any detector configuration is provided (detector-name, detector-version, detector-url), all three must be provided."
    );
    return;
  }

  // Use provided detector config or defaults
  const detector = hasAllDetectorInputs
    ? {
        name: detectorName,
        version: detectorVersion,
        url: detectorUrl,
      }
    : {
        name: "Component Detection",
        version: "0.0.1",
        url: "https://github.com/step-security/component-detection-dependency-submission-action",
      };

  let snapshot = new Snapshot(detector, github.context, {
    correlator: correlatorInput,
    id: github.context.runId.toString(),
  });

  core.debug(`Manifests: ${manifests?.length}`);

  manifests?.forEach((manifest) => {
    core.debug(`Manifest: ${JSON.stringify(manifest)}`);
    snapshot.addManifest(manifest);
  });

  // Override snapshot ref and sha if provided
  const snapshotSha = core.getInput("snapshot-sha")?.trim();
  const snapshotRef = core.getInput("snapshot-ref")?.trim();

  if (snapshotSha) {
    snapshot.sha = snapshotSha;
  }

  if (snapshotRef) {
    snapshot.ref = snapshotRef;
  }

  await retrySnapshotSubmission(
    () => submitSnapshot(snapshot),
    core.warning
  );
}

run().catch((error) => {
  core.setFailed(error instanceof Error ? error.message : String(error));
});
