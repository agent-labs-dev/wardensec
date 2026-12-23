import { ASSUME_ROLE } from "../model/account-reads.js";

export function accountDenialWords(managementHub: boolean): string {
  const cause = `${ASSUME_ROLE} was denied. The member read role is likely missing or does not trust this hub.`;
  return managementHub
    ? `${cause} This hub is in the organization's management account. For organization-wide coverage, move it to a member account and enroll the unread account. For hub-only coverage, limit the signed account scope to the hub.`
    : `${cause} Repair the wardensec-member stack in this account with the current hub's settings.`;
}

export function moreAccountDenials(count: number): string {
  return `Other accounts were denied this read (${count}). See account coverage in the run record.`;
}
