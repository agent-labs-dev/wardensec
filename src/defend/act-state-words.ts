export const ACT_STATE_WORDS = Object.freeze({
  never_started: "The action never started. Nothing was changed.",
  undoing: "Undo is in progress.",
  unread: "The action’s current state could not be read.",
  in_force: "In force: its effect was read back after the change.",
  contested: "The hold is contested. Check the target.",
  applying: "The write outcome is pending verification.",
  failed_nothing: "A step failed. Nothing was applied; the undo has nothing to undo.",
  failed_undone: "A change may remain. Undo is pending verification.",
  failed_review: "Automatic undo stopped. Check the original target and the remaining undo step.",
  ended: "This action has ended.",
  undone: "This action was undone.",
  not_in_force: "Other actions",
});
