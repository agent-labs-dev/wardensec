import type { AuthorityKind } from "../../authority/kernel/body.js";

interface VerifiedDraftCase {
  readonly suite: string;
  readonly title: string;
  readonly kind: AuthorityKind;
  readonly producers: readonly string[];
}

// Each source expression here ran in the named case's selected form or draft route.
export const VERIFIED_DRAFT_CASES: readonly VerifiedDraftCase[] = [
  {
    suite: "src/console/authority/routes.test.ts",
    title: "Settings decoy controls > renders, signs and folds ember.drill",
    kind: "ember.drill",
    producers: [
      "src/console/authority/ember-forms.ts#emberControlFields#886705-e70868",
      "src/console/authority/ember-forms.ts#controlForm#c927bc-cddbad",
      "src/console/authority/ember-forms.ts#emberControlsHtml#283fd9-e01a1a",
      "src/console/authority/routes.ts#draftRoute#1588f9-11b0e0",
      "src/console/authority/routes.ts#draftRoute#df37d8-369b98",
    ],
  },
  {
    suite: "src/console/authority/routes.test.ts",
    title: "Settings decoy controls > renders, signs and folds ember.except",
    kind: "ember.except",
    producers: [
      "src/console/authority/ember-forms.ts#emberControlFields#15eb00-1999bb",
      "src/console/authority/ember-forms.ts#emberControlsHtml#a3d5d3-68bc13",
    ],
  },
  {
    suite: "src/console/authority/channels.test.ts",
    title:
      "through the console's draft and decide routes > signs and folds 'secret.stage' / 'stage address' through its route",
    kind: "secret.stage",
    producers: [
      "src/console/authority/channels.ts#channelForm#96f32e-78e05e",
      "src/console/authority/channels.ts#stage#79d9d6-855fab",
      "src/console/pages/settings/alerts.ts#stageForm#b6ef2c-71f7f1",
    ],
  },
  {
    suite: "src/console/authority/channels.test.ts",
    title:
      "through the console's draft and decide routes > signs and folds 'witness.channels' / 'confirm notice address' through its route",
    kind: "witness.channels",
    producers: [
      "src/console/authority/channels.ts#channelForm#27cedd-63b2c0",
      "src/console/authority/channels.ts#confirm#cebb0d-50b0ba",
    ],
  },
  {
    suite: "src/console/authority/channels.test.ts",
    title:
      "through the console's draft and decide routes > signs and folds 'witness.channels' / 'pager' through its route",
    kind: "witness.channels",
    producers: [
      "src/console/authority/channels.ts#addEmail#40ce77-3272dd",
      "src/console/authority/channels.ts#channelForm#1c593f-006819",
      "src/console/authority/channels.ts#channelsDraft#1e5aa0-a51751",
      "src/console/authority/routes.ts#draftRoute#7771b7-c16e48",
      "src/console/authority/routes.ts#draftRoute#db70dd-3e4a34",
      "src/console/pages/settings/alerts.ts#addEmailForm#5d483e-17b0b5",
      "src/console/pages/settings/alerts.ts#changeForm#007648-3ca026",
    ],
  },
  {
    suite: "src/console/authority/channels.test.ts",
    title:
      "through the console's draft and decide routes > signs and folds 'witness.channels' / 'remove report' through its route",
    kind: "witness.channels",
    producers: [
      "src/console/authority/channels.ts#channelForm#8acfa9-cc456c",
      "src/console/authority/channels.ts#remove#5b640d-b4b767",
    ],
  },
  {
    suite: "src/console/authority/channels.test.ts",
    title:
      "through the console's draft and decide routes > signs and folds 'witness.channels' / 'replace address' through its route",
    kind: "witness.channels",
    producers: [
      "src/console/authority/channels.ts#channelForm#332a1b-2f8141",
      "src/console/authority/channels.ts#restage#febcaf-08f0a2",
    ],
  },
  {
    suite: "src/console/authority/channels.test.ts",
    title:
      "through the console's draft and decide routes > signs and folds 'witness.channels' / 'replace webhook' through its route",
    kind: "witness.channels",
    producers: ["src/console/pages/settings/alerts.ts#changeAddress#5ec634-5abb03"],
  },
  {
    suite: "src/console/authority/channels.test.ts",
    title:
      "through the console's draft and decide routes > signs and folds 'witness.channels' / 'slack' through its route",
    kind: "witness.channels",
    producers: [
      "src/console/authority/channels.ts#addWebhook#51be6e-dd22a5",
      "src/console/authority/channels.ts#channelForm#ef9196-bc2b4c",
      "src/console/pages/settings/alerts.ts#addChannelForm#ded304-df8b9c",
    ],
  },
  {
    suite: "src/console/authority/channels.test.ts",
    title:
      "through the console's draft and decide routes > signs and folds 'witness.channels' / 'verified deployment' through its route",
    kind: "witness.channels",
    producers: ["src/console/authority/routes.ts#draftRoute#0f046f-625c4d"],
  },
  {
    suite: "src/console/authority/channels.test.ts",
    title:
      "through the console's draft and decide routes > signs and folds 'witness.channels' / 'webhook' through its route",
    kind: "witness.channels",
    producers: ["src/console/authority/channels.ts#channelForm#a2339d-b7cce3"],
  },
  {
    suite: "src/console/authority/channels.test.ts",
    title:
      "through the console's draft and decide routes > signs and folds 'witness.test' / 'pager delivery' through its route",
    kind: "witness.test",
    producers: [
      "src/console/authority/routes.ts#draftRoute#703408-ff0322",
      "src/console/authority/routes.ts#draftRoute#735f29-2e4d9f",
      "src/console/pages/settings/alerts.ts#emailTests#2d119b-2be05a",
    ],
  },
  {
    suite: "src/console/authority/params-form.test.ts",
    title: "the install parameter form > round trips the legacy install parameter deployment",
    kind: "install.params",
    producers: [
      "src/console/authority/params-form.ts#paramsForm#ae1ff8-2c34ca",
      "src/console/authority/routes.ts#draftRoute#21b516-7a27bf",
      "src/console/authority/routes.ts#draftRoute#a86f6f-ba7a79",
      "src/console/pages/params.ts#formHtml#992741-6da463",
    ],
  },
  {
    suite: "src/console/authority/params-form.test.ts",
    title: "the install parameter form > round trips the paired install parameter deployment",
    kind: "install.params",
    producers: ["src/console/authority/routes.ts#draftRoute#2642f6-de67aa"],
  },
  {
    suite: "src/console/authority/params-form.test.ts",
    title: "the install parameter form > round trips the single install parameter deployment",
    kind: "install.params",
    producers: [
      "src/console/authority/routes.ts#draftRoute#2b7d07-80c898",
      "src/console/authority/routes.ts#draftRoute#41da99-c7ebca",
    ],
  },
  {
    suite: "src/console/authority/defend-forms.test.ts",
    title: "Limits > signs an explicit block-set choice and rejects ambiguous input",
    kind: "defend.settings",
    producers: ["src/console/authority/defend-forms.ts#settingsFields#d49782-ae5378"],
  },
  {
    suite: "src/console/authority/routes.test.ts",
    title:
      "a Settings › Defend form through the draft route > 'defend.disable'/'legacy' drafts, renders, signs and folds",
    kind: "defend.disable",
    producers: ["src/console/pages/settings/defend.ts#turnOff#da6403-4e5fc9"],
  },
  {
    suite: "src/console/authority/routes.test.ts",
    title:
      "a Settings › Defend form through the draft route > 'defend.disable'/'local deployment' drafts, renders, signs and folds",
    kind: "defend.disable",
    producers: ["src/console/authority/routes.ts#draftRoute#d38ea2-848a9e"],
  },
  {
    suite: "src/console/authority/routes.test.ts",
    title:
      "a Settings › Defend form through the draft route > 'defend.enable'/'initial choice' drafts, renders, signs and folds",
    kind: "defend.enable",
    producers: [
      "src/console/authority/routes.ts#draftRoute#4150f1-d875d4",
      "src/console/pages/settings/defend.ts#draftForm#3ef5ea-16bc2c",
    ],
  },
  {
    suite: "src/console/authority/routes.test.ts",
    title:
      "a Settings › Defend form through the draft route > 'defend.enable'/'turn on again' drafts, renders, signs and folds",
    kind: "defend.enable",
    producers: [
      "src/console/authority/defend-forms.ts#defendForm#33bdc3-f2127a",
      "src/console/authority/defend-forms.ts#enableFields#bb9e10-c2a864",
      "src/console/authority/defend-forms.ts#enableFields#77b019-da1efa",
      "src/console/authority/routes.ts#draftRoute#6214c4-fe3811",
      "src/console/pages/settings/defend.ts#turnOnForm#df7c0a-fff7ea",
    ],
  },
  {
    suite: "src/console/authority/routes.test.ts",
    title:
      "a Settings › Defend form through the draft route > 'defend.enable'/'member deployment' drafts, renders, signs and folds",
    kind: "defend.enable",
    producers: ["src/console/authority/routes.ts#draftRoute#ac43ee-23dde4"],
  },
  {
    suite: "src/console/authority/routes.test.ts",
    title:
      "a Settings › Defend form through the draft route > 'defend.order'/'managed' drafts, renders, signs and folds",
    kind: "defend.order",
    producers: [
      "src/console/authority/defend-forms.ts#defendForm#a238c5-da7ad3",
      "src/console/authority/defend-forms.ts#managedFields#544691-604df1",
      "src/console/authority/managed-order-form.ts#managedOrderFields#f40625-71fa80",
      "src/console/pages/settings/defend-templates.ts#choiceForm#a5c37e-25d463",
    ],
  },
  {
    suite: "src/console/authority/routes.test.ts",
    title:
      "a Settings › Defend form through the draft route > 'defend.order'/'nightly' drafts, renders, signs and folds",
    kind: "defend.order",
    producers: [
      "src/console/authority/defend-forms.ts#defendForm#ac42bc-7994e3",
      "src/console/authority/defend-forms.ts#nightWatchFields#6c3d52-ca4ab8",
      "src/console/pages/settings/defend.ts#issueForm#5f484e-b17bbd",
    ],
  },
  {
    suite: "src/console/authority/routes.test.ts",
    title:
      "a Settings › Defend form through the draft route > 'defend.order_end'/'end night watch' drafts, renders, signs and folds",
    kind: "defend.order_end",
    producers: [
      "src/console/authority/defend-forms.ts#defendForm#4fff21-2bf22a",
      "src/console/authority/defend-forms.ts#orderEndFields#03f6f2-daf6ce",
      "src/console/pages/settings/defend.ts#standingOrders#09b90c-0f9c91",
    ],
  },
  {
    suite: "src/console/authority/routes.test.ts",
    title:
      "a Settings › Defend form through the draft route > 'defend.order_review'/'read completed rehearsal' drafts, renders, signs and folds",
    kind: "defend.order_review",
    producers: [
      "src/console/authority/defend-forms.ts#defendForm#8b1bd5-95adf5",
      "src/console/authority/defend-forms.ts#orderReviewFields#7203b3-3d1671",
      "src/console/pages/settings/defend-rehearsal.ts#renderRehearsalReport#b2ca28-df9169",
    ],
  },
  {
    suite: "src/console/authority/routes.test.ts",
    title: "a Settings › Defend form through the draft route > 'defend.pause'/'pause' drafts, renders, signs and folds",
    kind: "defend.pause",
    producers: [
      "src/console/authority/defend-forms.ts#defendForm#19e6ce-9d1ee1",
      "src/console/pages/settings/defend.ts#defendSection#bb9e62-955de0",
    ],
  },
  {
    suite: "src/console/authority/routes.test.ts",
    title:
      "a Settings › Defend form through the draft route > 'defend.pause'/'pause again' drafts, renders, signs and folds",
    kind: "defend.pause",
    producers: ["src/console/pages/settings/defend.ts#turnOff#15bdf3-07c2e7"],
  },
  {
    suite: "src/console/authority/routes.test.ts",
    title:
      "a Settings › Defend form through the draft route > 'defend.resume'/'resume' drafts, renders, signs and folds",
    kind: "defend.resume",
    producers: ["src/console/pages/settings/defend.ts#defendSection#8c3185-6e7ec5"],
  },
  {
    suite: "src/console/authority/routes.test.ts",
    title:
      "a Settings › Defend form through the draft route > 'defend.settings'/'break-glass identity' drafts, renders, signs and folds",
    kind: "defend.settings",
    producers: [
      "src/console/authority/defend-forms.ts#settingsFields#735113-db9406",
      "src/console/authority/defend-forms.ts#settingsFields#853260-d295d0",
    ],
  },
  {
    suite: "src/console/authority/routes.test.ts",
    title:
      "a Settings › Defend form through the draft route > 'defend.settings'/'deploy assumer' drafts, renders, signs and folds",
    kind: "defend.settings",
    producers: ["src/console/authority/defend-forms.ts#settingsFields#dd28f1-c3e47a"],
  },
  {
    suite: "src/console/authority/routes.test.ts",
    title:
      "a Settings › Defend form through the draft route > 'defend.settings'/'limit' drafts, renders, signs and folds",
    kind: "defend.settings",
    producers: [
      "src/console/authority/defend-forms.ts#defendForm#58be39-7c69f3",
      "src/console/authority/defend-forms.ts#settingsFields#18ebc9-153232",
      "src/console/authority/defend-forms.ts#settingsFields#481b1a-f8d479",
      "src/console/pages/settings/defend.ts#limitsForm#a85323-ae9c50",
    ],
  },
  {
    suite: "src/console/authority/routes.test.ts",
    title:
      "a Settings › Defend form through the draft route > 'defend.settings'/'protect an identity' drafts, renders, signs and folds",
    kind: "defend.settings",
    producers: [
      "src/console/authority/defend-forms.ts#settingsFields#2d9333-9df3a7",
      "src/console/authority/defend-forms.ts#settingsFields#d04541-558e69",
    ],
  },
  {
    suite: "src/console/authority/routes.test.ts",
    title:
      "a Settings › Defend form through the draft route > 'defend.settings'/'stop protecting an identity' drafts, renders, signs and folds",
    kind: "defend.settings",
    producers: ["src/console/authority/defend-forms.ts#settingsFields#bf5cac-540825"],
  },
  {
    suite: "src/console/decide.test.ts",
    title: "exception records accepted from their console forms > end a class from the Settings exception form",
    kind: "revoke",
    producers: [
      "src/console/authority/exceptions.ts#draftEnd#7dcdfc-404f33",
      "src/console/pages/settings/exceptions.ts#endForm#bbbfd6-724b46",
    ],
  },
  {
    suite: "src/console/decide.test.ts",
    title: "exception records accepted from their console forms > renew a class from the Settings exception form",
    kind: "accept_class",
    producers: [
      "src/console/authority/exceptions.ts#draftRenew#072b2a-74a4d8",
      "src/console/authority/exceptions.ts#draftRenew#24aa04-ba5cbd",
      "src/console/pages/settings/exceptions.ts#renewForm#5f0d93-095b7b",
    ],
  },
  {
    suite: "src/console/decide.test.ts",
    title:
      "exception records accepted from their console forms > adds a scan's known-good candidate account from the Settings exception form",
    kind: "policy.change",
    producers: ["src/console/pages/settings/exceptions.ts#candidateForm#25823b-c2010a"],
  },
  {
    suite: "src/console/decide.test.ts",
    title: "exception records accepted from their console forms > signs and folds a contested suppression",
    kind: "suppress",
    producers: ["src/console/authority/exceptions.ts#draftSuppress#ac4a04-b0c37a"],
  },
  {
    suite: "src/console/decide.test.ts",
    title: "exception records accepted from their console forms > signs and folds a plain suppression",
    kind: "suppress",
    producers: ["src/console/pages/harden.ts#suppressionForms#f27912-985325"],
  },
  {
    suite: "src/console/decide.test.ts",
    title: "exception records accepted from their console forms > signs and folds a renew suppression",
    kind: "suppress",
    producers: ["src/console/authority/exceptions.ts#draftRenew#fdb037-b80765"],
  },
  {
    suite: "src/console/decide.test.ts",
    title: "exception records accepted from their console forms > signs the finding page's accept_class form",
    kind: "accept_class",
    producers: [
      "src/console/authority/exceptions.ts#classBody#c99bec-d36251",
      "src/console/authority/exceptions.ts#draftAcceptClass#1d0b0a-0c19e3",
      "src/console/pages/finding.ts#exceptionForms#d461b9-3922d8",
    ],
  },
  {
    suite: "src/console/decide.test.ts",
    title: "exception records accepted from their console forms > signs the finding page's suppress form",
    kind: "suppress",
    producers: [
      "src/console/authority/exceptions.ts#draftSuppress#8e5d28-37e018",
      "src/console/authority/exceptions.ts#suppressBody#7b657c-d9a747",
      "src/console/pages/finding.ts#exceptionForms#dfe9c9-d538b5",
      "src/console/pages/finding.ts#form#14ee65-2ec737",
    ],
  },
  {
    suite: "src/console/decide.test.ts",
    title:
      "exception records accepted from their console forms > signs the policy form shown for a tightening proposal",
    kind: "policy.change",
    producers: ["src/console/pages/harden.ts#tightenForm#292d72-e33da4"],
  },
  {
    suite: "src/console/pages/cases.test.ts",
    title: "the case page's Close and Downgrade > case.close signs and folds the record posted from the current case",
    kind: "case.close",
    producers: [
      "src/console/authority/case-forms.ts#caseForm#bf21a2-474f28",
      "src/console/authority/routes.ts#draftRoute#1158e6-b44ff6",
      "src/console/authority/routes.ts#draftRoute#171df6-5d4ea4",
      "src/console/pages/case-decide.ts#caseDecideForms#2024f7-476167",
      "src/console/pages/case-decide.ts#caseFormHtml#479922-ccd4a0",
    ],
  },
  {
    suite: "src/console/pages/cases.test.ts",
    title: "the case page's Close and Downgrade > signs and folds Teach this value from the baseline finding",
    kind: "baseline.accept",
    producers: [
      "src/console/authority/case-forms.ts#teachForm#5e79e0-ec76e7",
      "src/console/authority/routes.ts#draftRoute#65fcad-4cfe98",
      "src/console/authority/routes.ts#draftRoute#8ba6e7-d7c875",
      "src/console/pages/case-decide.ts#teachFormHtml#bac1f8-c41e15",
    ],
  },
  {
    suite: "src/console/pages/keepers.test.ts",
    title:
      "the Approvers route > 'credential.freeze': 'another keeper\\'s key' signs the form's record and is accepted",
    kind: "credential.freeze",
    producers: [
      "src/console/authority/routes.ts#fieldsOf#4a31b7-ea62ea",
      "src/console/pages/keepers.ts#credentialItem#9c2343-c35847",
    ],
  },
  {
    suite: "src/console/pages/keepers.test.ts",
    title: "the Approvers route > 'credential.revoke': 'own spare key' signs the form's record and is accepted",
    kind: "credential.revoke",
    producers: ["src/console/pages/settings/people.ts#passkeysBlock#4fdda7-76cae7"],
  },
  {
    suite: "src/console/pages/keepers.test.ts",
    title: "the Approvers route > 'keeper.confirm': 'confirm the accepted key' signs the form's record and is accepted",
    kind: "keeper.confirm",
    producers: [
      "src/console/pages/keepers.ts#draftForm#562a2d-574be7",
      "src/console/pages/keepers.ts#keeperItem#f0614b-7c9714",
    ],
  },
  {
    suite: "src/console/pages/keepers.test.ts",
    title:
      "the Approvers route > invites, enrols two passkeys from the panel, confirms, and the pair then decides together",
    kind: "keeper.accept",
    producers: ["src/console/pages/keepers.ts#invitedPanel#6aa27b-d9b263", "src/signer/page.ts#done#45b388-cf49f6"],
  },
  {
    suite: "src/console/pages/keepers.test.ts",
    title: "the Approvers route > 'keeper.invite': 'legacy invitation panel' signs the form's record and is accepted",
    kind: "keeper.invite",
    producers: [
      "src/console/authority/draft.ts#draftAuthority#f5edd2-ce2da7",
      "src/console/authority/routes.ts#draftRoute#2d92b0-63bb57",
      "src/console/authority/routes.ts#draftRoute#87dbd0-6d88c9",
      "src/console/authority/routes.ts#fieldsOf#30f153-e3eb17",
      "src/console/authority/routes.ts#inviteFields#d306ee-d0dd11",
      "src/console/pages/keepers.ts#keepersBody#6b80d9-0eacbb",
    ],
  },
  {
    suite: "src/console/pages/keepers.test.ts",
    title: "the Approvers route > 'keeper.invite': 'typed invitation' signs the form's record and is accepted",
    kind: "keeper.invite",
    producers: ["src/console/pages/settings/people.ts#keepersBlock#92729c-f1bc21"],
  },
  {
    suite: "src/console/pages/keepers.test.ts",
    title: "the Approvers route > 'keeper.remove': 'departed keeper' signs the form's record and is accepted",
    kind: "keeper.remove",
    producers: ["src/console/pages/settings/people.ts#keepersBlock#8cd2d6-ef5287"],
  },
  {
    suite: "src/console/pages/keepers.test.ts",
    title: "the Approvers route > 'people.set': 'invite a viewer' signs the form's record and is accepted",
    kind: "people.set",
    producers: [
      "src/console/authority/routes.ts#fieldsOf#6ab944-f43ff7",
      "src/console/authority/routes.ts#readerFields#324d72-956518",
      "src/console/pages/settings/people.ts#viewersBlock#5e0860-7989ca",
    ],
  },
  {
    suite: "src/console/pages/keepers.test.ts",
    title: "the Approvers route > 'people.set': 'remove a viewer' signs the form's record and is accepted",
    kind: "people.set",
    producers: [
      "src/console/authority/routes.ts#fieldsOf#ce758d-d5ff0a",
      "src/console/pages/settings/people.ts#viewersBlock#574e79-1c261f",
    ],
  },
  {
    suite: "src/console/pages/keepers.test.ts",
    title: "the Approvers route > 'recovery.set': 'recovery wait' signs the form's record and is accepted",
    kind: "recovery.set",
    producers: [
      "src/console/authority/routes.ts#fieldsOf#47596a-88ff97",
      "src/console/authority/routes.ts#recoveryFields#4eaa7c-9cd887",
      "src/console/pages/settings/people.ts#securityBlock#f752e1-3d2f5a",
      "src/console/pages/settings/people.ts#typedForm#6191ab-667589",
    ],
  },
  {
    suite: "src/console/pages/keepers.test.ts",
    title: "the Approvers route > 'trust.restrict': 'refuse model' signs the form's record and is accepted",
    kind: "trust.restrict",
    producers: [
      "src/console/authority/routes.ts#fieldsOf#fac4ff-5ebfce",
      "src/console/authority/routes.ts#restrictFields#8918ef-91b9c8",
      "src/console/pages/settings/people.ts#securityBlock#0b030c-bfaa6b",
    ],
  },
  {
    suite: "src/console/pages/needs.test.ts",
    title:
      "a new resource matches an existing pass > serves the row from the run's own board, and the form drafts pass.extend for that pass and finding",
    kind: "pass.extend",
    producers: [
      "src/console/authority/exceptions.ts#draftPassExtend#02e0cf-e84c59",
      "src/console/authority/exceptions.ts#finish#51759c-af5d30",
      "src/console/pages/needs.ts#passRow#34e09f-a077ae",
    ],
  },
  {
    suite: "src/console/pages/rules-updates.test.ts",
    title: "the Updates tab > signs and folds the verified pack offered by the Updates form",
    kind: "policy.change",
    producers: [
      "src/console/authority/routes.ts#draftRoute#6dcc59-467dab",
      "src/console/pages/rules-updates.ts#draftAdoptForm#dbb75e-d43a48",
    ],
  },
  {
    suite: "src/console/pages/settings/licence.test.ts",
    title: "Settings › License > signs and folds a verified license posted from the Settings form",
    kind: "license.install",
    producers: [
      "src/console/authority/routes.ts#fieldsOf#5cb02c-6d397d",
      "src/console/authority/routes.ts#licenceFields#88af0e-de0ff4",
      "src/console/pages/settings/licence.ts#addForm#9cc089-300bc6",
    ],
  },
  {
    suite: "src/console/routes/rules.test.ts",
    title:
      "signing a rule needs a preview on its exact conditions > drafts through the generic policy form when a preview ran, in shadow by default",
    kind: "policy.change",
    producers: ["src/console/pages/rule.ts#draftTurnOffForm#9e3018-58e067"],
  },
  {
    suite: "src/console/routes/rules.test.ts",
    title:
      "signing a rule needs a preview on its exact conditions > queues an ECS request, previews stored evidence once, and signs that result and its fixtures",
    kind: "policy.change",
    producers: ["src/console/authority/routes.ts#draftRoute#d4ad43-fd313e#1"],
  },
  {
    suite: "src/console/settings.e2e.test.ts",
    title:
      "every Settings row a shipped reader reads: Change, draft, sign, fold, read > agents reads agents.model_target as signed, and opens no file for it",
    kind: "policy.change",
    producers: ["src/console/authority/routes.ts#draftRoute#722a0f-87b3c1"],
  },
  {
    suite: "src/console/settings.e2e.test.ts",
    title:
      "every Settings row a shipped reader reads: Change, draft, sign, fold, read > scope.accounts signs the deployment that the real policy route attaches",
    kind: "policy.change",
    producers: [
      "src/console/authority/effect-draft.ts#computePolicyEffect#7a5962-7b42d8",
      "src/console/authority/effect-draft.ts#computePolicyEffect#b1b73a-77e165",
      "src/console/authority/effect-draft.ts#draftPolicyChange#4a261f-473965",
      "src/console/authority/effect-draft.ts#draftPolicyChange#7f2789-ab0686",
      "src/console/authority/effect-draft.ts#draftPolicyChange#de3431-50174c",
      "src/console/authority/effect-draft.ts#draftPolicyChange#de3d11-32652a",
      "src/console/authority/policy-form.ts#readPolicyForm#8b027d-7294e7",
      "src/console/authority/routes.ts#draftRoute#0078cd-b0500c",
      "src/console/authority/routes.ts#draftRoute#6b6988-93c2b3",
      "src/console/authority/routes.ts#draftRoute#cd0822-ad3cf2",
      "src/console/authority/routes.ts#draftRoute#d4ad43-fd313e#2",
      "src/console/pages/settings/watching.ts#accountsPicker#d697f3-24751f",
    ],
  },
  {
    suite: "src/console/settings.e2e.test.ts",
    title:
      "every Settings row a shipped reader reads: Change, draft, sign, fold, read > scope.regions signs the deployment that the real policy route attaches",
    kind: "policy.change",
    producers: [
      "src/console/authority/effect-draft.ts#draftPolicyChange#79246a-582cb6",
      "src/console/authority/policy-form.ts#shell#12a285-103d97",
      "src/console/authority/routes.ts#draftRoute#03ff78-72ea0d",
      "src/console/authority/routes.ts#draftRoute#1006d4-88106b",
      "src/console/authority/routes.ts#draftRoute#d4ad43-fd313e#3",
    ],
  },
  {
    suite: "src/console/settings.e2e.test.ts",
    title:
      "every Settings row a shipped reader reads: Change, draft, sign, fold, read > signs the Watching schedule's pause and resume forms",
    kind: "policy.change",
    producers: ["src/console/pages/settings/watching.ts#pauseForm#35479b-36bc56"],
  },
  {
    suite: "src/console/stocked-releases.test.ts",
    title:
      "Install › Version offers Adopt for a stocked newer release > submits the Install form for adoption with deployment through the signer and fold",
    kind: "release.adopt",
    producers: [
      "src/console/authority/release-adoption.ts#decideAdoption#5cda23-839a4d",
      "src/console/authority/routes.ts#draftRoute#c84de5-5ce2bb",
    ],
  },
  {
    suite: "src/console/stocked-releases.test.ts",
    title:
      "Install › Version offers Adopt for a stocked newer release > submits the Install form for ordinary adoption through the signer and fold",
    kind: "release.adopt",
    producers: ["src/console/pages/release.ts#adoptForm#5fe7cb-b547c8"],
  },
  {
    suite: "src/console/pages/settings/people.test.ts",
    title: "Settings › People > sets Approvals needed with one number per kind of change, drafted as quorum.set",
    kind: "quorum.set",
    producers: [
      "src/console/authority/routes.ts#fieldsOf#0aa013-18c1c7",
      "src/console/authority/routes.ts#quorumFields#10329b-fe4006",
      "src/console/pages/settings/people.ts#approvalsBlock#0ce6b0-b14af0",
    ],
  },
  {
    suite: "src/console/pages/keepers.test.ts",
    title: "the Approvers route > adds a spare from /settings with the browser's own claim and approval signature",
    kind: "credential.add",
    producers: [
      "src/console/pages/settings/people.ts#passkeysBlock#3ca9de-ae98f2",
      "src/signer/page.ts#done#d11c37-2de13b",
    ],
  },
  {
    suite: "src/console/pages/keepers.test.ts",
    title: "the Approvers route > adds a spare from /passkeys with the browser's own claim and approval signature",
    kind: "credential.add",
    producers: ["src/console/pages/passkeys.ts#renderPasskeys#e14cc4-7ccd3a"],
  },
  {
    suite: "src/console/pages/keepers.test.ts",
    title:
      "the Approvers route > adds a spare from legacy Approvers panel with the browser's own claim and approval signature",
    kind: "credential.add",
    producers: ["src/console/pages/keepers.ts#keepersBody#8207ca-4301f8"],
  },
  {
    suite: "src/console/pages/keepers.test.ts",
    title: "the Approvers route > 'withdraw': 'one waiting record' signs the form's record and is accepted",
    kind: "withdraw",
    producers: ["src/console/pages/keepers.ts#yourWaiting#b1a7ca-595e26"],
  },
  {
    suite: "src/console/pages/keepers.test.ts",
    title: "the Approvers route > 'withdraw': 'all waiting records' signs the form's record and is accepted",
    kind: "withdraw",
    producers: ["src/console/pages/keepers.ts#yourWaiting#f77b7c-ba0922"],
  },
  {
    suite: "src/console/pages/pending.test.ts",
    title: "the Pending page > approve signs the exact target named by the Pending form",
    kind: "approve",
    producers: ["src/console/pages/pending.ts#form#9978f1-2a0013"],
  },
  {
    suite: "src/authority/genesis-pairing.test.ts",
    title: "paired first signature > folds the browser ceremony issued and confirmed by terminal pairing",
    kind: "genesis",
    producers: [
      "src/authority/genesis-pairing.ts#reviewPairing#fd47ef-b5e29e",
      "src/authority/genesis-pairing.ts#reviewPairing#681019-763d43",
      "src/console/authority/genesis.ts#draftGenesis#229401-ff0182",
      "src/setup/first-signature.ts#pairFirstSignature#6197b3-48f002",
      "src/setup/founding-draft.ts#issueFoundingDraft#7f751a-65de64",
      "src/setup/founding-draft.ts#issueFoundingDraft#75db0c-efc138",
      "src/signer/page.ts#done#678037-eb02f2",
      "src/signer/page.ts#done#687cd7-93f5e3",
      "src/signer/page.ts#done#60b8a2-526420",
      "src/signer/page.ts#done#da97df-f1b55c",
      "src/signer/page.ts#done#8fdc06-c5a3f1",
    ],
  },
  {
    suite: "src/console/pages/onboarding.test.ts",
    title:
      "onboarding over HTTP, to position 0 > the setup form records each supported Defend choice (the default path)",
    kind: "genesis",
    producers: [
      "src/console/pages/genesis.ts#genesisDraftRoute#7a1f26-36e6b7",
      "src/console/pages/genesis.ts#genesisDraftRoute#f90083-e9bda5",
      "src/console/pages/genesis.ts#genesisDraftRoute#afe8ea-c0f32a",
      "src/console/pages/onboarding.ts#firstSignatureForm#d6dbea-f30f7d",
    ],
  },
  {
    suite: "src/console/pages/onboarding.test.ts",
    title:
      "onboarding over HTTP, to position 0 > the setup form records each supported Defend choice (Defend on, identity)",
    kind: "genesis",
    producers: ["src/console/authority/genesis.ts#draftGenesis#bd0ee3-6f72a3"],
  },
  {
    suite: "src/console/pages/onboarding.test.ts",
    title: "onboarding over HTTP, to position 0 > folds the Defend opt-in offered after a Watch-only first signature",
    kind: "defend.enable",
    producers: ["src/console/pages/onboarding.ts#afterOnboardingCard#0081d0-32f496"],
  },
  {
    suite: "src/console/pages/onboarding.test.ts",
    title:
      "onboarding over HTTP, to position 0 > the first sign-in lands on onboarding; Review, one signature, and the choices are in effect",
    kind: "genesis",
    producers: [
      "src/console/pages/onboarding.ts#reviewBody#71e1db-7c66b7",
      "src/console/authority/genesis.ts#draftGenesis#6ab568-25e2ea",
      "src/console/authority/genesis.ts#draftGenesis#8a5986-3fafed",
    ],
  },
  {
    suite: "src/console/pages/onboarding.test.ts",
    title:
      "onboarding over HTTP, to position 0 > folds the first signature after revising the draft from the retry form",
    kind: "genesis",
    producers: ["src/console/pages/genesis.ts#passkeyPage#be5248-f87da7"],
  },
  {
    suite: "src/console/pages/onboarding.test.ts",
    title:
      "onboarding over HTTP, to position 0 > drafts the words alone for an older install whose tag binds no address, and lands at head 0",
    kind: "genesis",
    producers: ["src/console/pages/genesis.ts#genesisDraftRoute#33535a-576a12"],
  },
  {
    suite: "src/console/pages/onboarding.test.ts",
    title:
      "onboarding over HTTP, to position 0 > goes from setup defaults to a paired signer and allows Defend to be deselected",
    kind: "genesis",
    producers: [
      "src/console/pages/genesis.ts#pairedReview#f429b1-4ac96c",
      "src/console/authority/genesis.ts#draftGenesis#447e23-d5986c",
    ],
  },
  {
    suite: "src/setup/edge-installed.test.ts",
    title: "signs and folds an endpoint switch from yes to no at the one-approver threshold",
    kind: "install.params",
    producers: [
      "src/setup/edge-switch.ts#signedEdgeSwitch#98f7cf-998c7e",
      "src/setup/edge-switch.ts#links#e76e0e-e3af63",
    ],
  },
  {
    suite: "src/setup/edge-installed.test.ts",
    title: "signs and folds an endpoint switch from yes to no at the two-approver threshold",
    kind: "approve",
    producers: ["src/setup/edge-switch.ts#signedEdgeSwitch#915071-456425"],
  },
  {
    suite: "src/console/authority/proof-forms.test.ts",
    title: "guides publication through the real Notary wire reply (countermand)",
    kind: "proof.publish",
    producers: [
      "src/cli/publication-approval.ts#makeSigningLink#17c122-913b55",
      "src/cli/publication-approval.ts#makeSigningLink#a52451-516ddf",
      "src/console/authority/proof-forms.ts#publishFields#4561ab-3dea7b",
      "src/console/authority/proof-forms.ts#proofForm#eaeb7f-714344",
    ],
  },
  {
    suite: "src/console/authority/proof-forms.test.ts",
    title: "guides publication through the real Notary wire reply (plain)",
    kind: "proof.withdraw",
    producers: [
      "src/console/authority/proof-forms.ts#withdrawFields#3c9645-6e3e20",
      "src/console/authority/proof-forms.ts#proofForm#c02675-d1d44b",
    ],
  },
  {
    suite: "src/gate/defend-deployment-review.test.ts",
    title:
      "first-time Defend on the deployed planning route > prepares an inert signed network and binds activation to AWS on 'ecs', recovering via 'settings' ('stand-down and renewal')",
    kind: "defend.enable",
    producers: [
      "src/console/authority/routes.ts#draftRoute#9d1ec8-3b67e2",
      "src/console/authority/routes.ts#draftRoute#3cdae4-ccc7ed",
    ],
  },
  {
    suite: "src/gate/defend-deployment-review.test.ts",
    title:
      "first-time Defend on the deployed planning route > prepares an inert signed network and binds activation to AWS on 'eks', recovering via 'settings' ('stand-down and renewal')",
    kind: "defend.enable",
    producers: ["src/console/authority/routes.ts#draftRoute#dc7195-503451"],
  },
  {
    suite: "src/gate/defend-deployment-review.test.ts",
    title:
      "first-time Defend on the deployed planning route > prepares an inert signed network and binds activation to AWS on 'ecs', recovering via 'cli' ('stand-down and renewal')",
    kind: "defend.enable",
    producers: [
      "src/gate/head-wiring.ts#defendPlan#eae26b-f3d0ff",
      "src/gate/head-wiring.ts#defendPlan#b8d858-a2e40c",
      "src/setup/dispatch.ts#runStagedDefendOn#c9ce9c-8a2f9f",
    ],
  },
  {
    suite: "src/console/routes/rules.test.ts",
    title:
      "signing a rule needs a preview on its exact conditions > signs and folds the wizard's selected review control",
    kind: "policy.change",
    producers: ["src/console/authority/policy-form.ts#renderPolicyEntryForm#1df9d9-ab68ef"],
  },
  {
    suite: "src/console/decide.test.ts",
    title:
      "exception records accepted from their console forms > keeps the rendered vulnerability reason in the initial record",
    kind: "suppress",
    producers: [
      "src/console/authority/exceptions.ts#draftSuppress#ccaa18-26d6ee",
      "src/console/authority/routes.ts#exceptionDraft#de791d-43a547",
    ],
  },
  {
    suite: "src/console/decide.test.ts",
    title:
      "exception records accepted from their console forms > keeps the rendered vulnerability reason in the renewal record",
    kind: "suppress",
    producers: ["src/console/authority/exceptions.ts#draftRenew#f082da-bd8b08"],
  },
  {
    suite: "src/console/pages/uninstall.test.ts",
    title: "the route > submits the whole rendered removal draft, signs it, and folds the submitted bytes",
    kind: "install.decommission",
    producers: ["src/console/pages/uninstall.ts#formHtml#ccfc26-4b4110"],
  },
  {
    suite: "src/console/authority/exceptions.test.ts",
    title: "an exception, judged by the newest finished scan > asks for a scan after FAILED and keeps everything typed",
    kind: "suppress",
    producers: [
      "src/console/authority/routes.ts#scanFirst#7dd1c0-e72dfb",
      "src/console/authority/unsaved.ts#formPage#0b7a2c-cc05e1",
      "src/console/authority/unsaved.ts#scanFirstPage#1a1860-492b77",
    ],
  },
];

export const FULLY_LINKED_PRODUCER_FILES: readonly string[] = [
  "src/console/authority/case-forms.ts",
  "src/console/authority/channels.ts",
  "src/console/authority/defend-forms.ts",
  "src/console/authority/draft.ts",
  "src/console/authority/effect-draft.ts",
  "src/console/authority/ember-forms.ts",
  "src/console/authority/managed-order-form.ts",
  "src/console/authority/params-form.ts",
  "src/console/authority/release-adoption.ts",
  "src/console/pages/case-decide.ts",
  "src/console/pages/finding.ts",
  "src/console/pages/harden.ts",
  "src/console/pages/keepers.ts",
  "src/console/pages/pending.ts",
  "src/console/pages/needs.ts",
  "src/console/pages/params.ts",
  "src/console/pages/passkeys.ts",
  "src/console/pages/release.ts",
  "src/console/pages/rule.ts",
  "src/console/pages/rules-updates.ts",
  "src/console/pages/settings/alerts.ts",
  "src/console/pages/settings/defend-rehearsal.ts",
  "src/console/pages/settings/defend-templates.ts",
  "src/console/pages/settings/defend.ts",
  "src/console/pages/settings/exceptions.ts",
  "src/console/pages/settings/licence.ts",
  "src/console/pages/settings/people.ts",
  "src/console/pages/settings/watching.ts",
  "src/authority/genesis-pairing.ts",
  "src/console/authority/genesis.ts",
  "src/console/pages/genesis.ts",
  "src/console/pages/onboarding.ts",
  "src/setup/first-signature.ts",
  "src/setup/founding-draft.ts",
  "src/setup/edge-switch.ts",
  "src/cli/publication-approval.ts",
  "src/gate/head-wiring.ts",
  "src/setup/dispatch.ts",
  "src/console/authority/policy-form.ts",
  "src/console/authority/exceptions.ts",
  "src/console/pages/uninstall.ts",
];
