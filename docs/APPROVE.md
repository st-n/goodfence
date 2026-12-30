# Approve a finding at GitHub

Goodfence stops a pull request that makes a check weaker. Sometimes that is what you want. Then an owner says yes to exactly that finding, in a comment.

## Say yes

1. Open the red check `goodfence` in the pull request and look at its last step. Under `[TO APPROVE]` is one line for each finding:

   ```text
   goodfence approve main: ignored codes python +1 in b.py [921c75825efe0e4c0c5489433e68f4da776750ec x1]
   ```

2. Copy the lines that you agree with into a new comment in the conversation of the pull request. Write nothing else in it, and at most ten lines. A line in a review does not count.
3. The check starts again by itself soon after. If it does not, go back to it and click **Re-run jobs**.

If you mistyped something, write a new comment. An edited comment never counts.

## When it ends

Your yes holds for this finding, in this pull request, into this branch. Later commits do not end it as long as the finding stays the same. It ends when

- the finding changes or there is more of it,
- the pull request is merged or closed (after a reopening you say yes again),
- you edit or delete the comment, or
- the list of owners on the target branch changes, for everybody.

A yes to settings, the policy, one of the two workflows, a check that goes or gets weaker, a test that is empty or did not run, stored answers of tests, a lone carriage return, or a file that goodfence cannot read to its end is for the whole pull request as it stands: every later change to it, also in code or docs, ends that yes. So say it last; taking in the target branch keeps it as long as the changes of the pull request stay the same.

## When you take it back

If the pull request is in a merge queue, take it out first. Then delete or edit the comment. The old green check can still count while `goodfence-again.yml` asks the GitHub API for the pull request, its commits and the owners on the target branch.

For an owner's comment, the workflow puts a second mark named `goodfence` on the pull request commit and any queue commit. This pending status stops the merge. Once the current run finishes, the workflow requests a rerun if needed. It clears the mark when it sees a new run or attempt for that commit. It does not confirm that the check has fetched the comments. If another withdrawal overlaps, the mark can briefly disappear before the workflow restores it.

**Wait for the new check to finish and look at its result.** If the mark stays pending, open its **Details** and click **Re-run jobs**, or push a new commit. If neither a mark nor a new run appears, click **Re-run jobs** on the check. Do the same after changing the list of owners. That ends every approval but starts no check.

## Set it up

Approval by pull request comment requires `schema = 2` and an `owners` list on the target branch. If you are upgrading from 0.18.0, [update goodfence everywhere](../README.md#update) and run `goodfence migrate --write` first.

1. Name the owners by their GitHub logins at the top of `.goodfence/config.toml`, before the first table.

   ```toml
   owners = ["ada"]
   ```

   When an owner takes another login, change the list at once: somebody else can take the old one.
2. Run `goodfence init --workflow`. It shows two workflows. With `--apply` it writes `goodfence.yml`, the check, and `goodfence-again.yml`, which starts it again, to `.github/workflows/`.
3. Commit all of it and merge it into the **default branch**. GitHub reads the workflow only there. If a check runs already and the policy there names no owner, it stops this change, because naming owners allows more: the owner merges it past the check once.
4. In a public repository GitHub blocks the event `pull_request_target` by default. Go to **Settings > Actions > Policies** and allow it for `goodfence.yml`. If you restrict events there, allow `issue_comment` for `goodfence-again.yml` too, and `merge_group` if you have a queue.
5. In the rules for the target branch, require the status check `goodfence` from the source GitHub Actions. Also require branches to be up to date, or a merge queue. In the queue, keep **Only merge non-failing pull requests** on: each entry is judged against the one before it.
6. Try it once: open a pull request that ignores a lint warning, see it red, approve it, see it green, delete the comment, see it red.

### If Actions may not write

`goodfence-again.yml` needs two rights to write: `actions` to start a run again, and `statuses` for the mark that stops a merge. If your rules forbid that, or you do not want it, delete the file; if it is on the target branch already, an owner approves that too. Then click **Re-run jobs** at the check after each approval, **and after each one that you take back**: until then a green check stays green.

## Why it is safe to run

- The workflows come from your default branch, and the program is one fixed version. GitHub confirms that our release built it.
- The check may read code and pull requests, and write nothing. Neither workflow uses a secret or an action of others.
- Whoever changes one of the two workflows, or deletes it, changes the check itself, so an owner must approve it. The same holds for a new one of the two with another text than ours. Only a newer version number in a file that nobody edited passes without that.
- No file of the pull request is written to the disk, and none is started. The step that reads its content has no token.
- If the answer of GitHub is an error, or a page or a field is missing, the check fails and nothing is approved.
- What starts the check again fetches no code and never puts a comment into a command. Only a comment of an owner in the policy of the target branch starts something. For a stranger who copies the line, GitHub runs a machine for some seconds, and no check starts.
- An app, an imported name or a deleted account never counts as an owner.

## On your own computer

`goodfence accept` approves for this clone alone. The approval ends when the finding changes or its commit is merged. A squash merge makes another commit, so run `goodfence accept --forget` after one.

The check, the Stop hook and a push compare with one fetched branch: that of the remote that the policy on the server names, else of `upstream`, else of `origin`. If it is not the branch in the policy, each of them says so in one line. If your `origin` has that branch and only the name of the server in the policy is unknown here, `goodfence doctor` alone says it. In a fork that is right, because `origin` is your copy. Elsewhere, look with `git remote -v` who added the remote. A remote that is this clone itself never counts.

## What it cannot do

- It proves that the login of an owner wrote the line. If an agent works under your login, it can say yes too. Give agents a login of their own.
- Nobody can approve settings that lie out of reach, such as behind a link that leads out of the repository.
- A yes does not cover files outside of the repository, such as one that settings name in `extends`.
- A yes covers what the finding shows. Code elsewhere that the approved piece uses can change later.
- Another workflow must not have a job named `goodfence`. GitHub then cannot tell the two checks apart, so look at every pull request that adds one.
- In a merge queue GitHub takes the workflow from the queued commit. A change to the workflow is therefore approved or refused before it enters the queue.
- **Re-run jobs** uses the workflow as it was at the first run, for up to 30 days and 50 times. A new commit, or an edited title, starts a new run.
- It works on github.com, not on a server of your own.

## GitHub's own pages

- Events: [pull_request_target and merge_group](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows), [using pull_request_target securely](https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target)
- Settings: [Actions policies](https://docs.github.com/en/actions/how-tos/administer/control-workflow-execution), [merge queue](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/configuring-pull-request-merges/managing-a-merge-queue)
- Taking back: [a check and a status with one name must both pass](https://docs.github.com/en/pull-requests/collaborating-with-pull-requests/collaborating-on-repositories-with-code-quality-features/troubleshooting-required-status-checks), [statuses](https://docs.github.com/en/rest/commits/statuses), [starting a run again](https://docs.github.com/en/rest/actions/workflow-runs)
- Rights: [permissions of a token](https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps), [re-runs](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/re-run-workflows-and-jobs), [required checks](https://docs.github.com/en/pull-requests/collaborating-with-pull-requests/collaborating-on-repositories-with-code-quality-features/troubleshooting-required-status-checks)
