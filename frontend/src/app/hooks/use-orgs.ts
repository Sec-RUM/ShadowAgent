import { useState } from "react";
import { useAdminMutation } from "./use-admin-mutation";
import { useAdminResource, type AdminConnection } from "./use-admin-resource";
import type { AuthSession, OrgInfo, OrgListItem, OrgMemberItem, SessionUser, SsoConfigItem, Toast } from "../types";

export type OrgContext = { orgs: OrgInfo[]; activeOrgId: number | null; activeOrgRole: string | null };
type SwitchReply = {
  access_token: string;
  expires_at: number;
  user: { id: string; name: string; email: string; role: string; created_at: string };
  org: OrgInfo;
};

export function useOrgSwitch({ session, connection, context, setSession, setUser, setContext, addToast, onSwitch }: {
  session: AuthSession | null;
  connection: AdminConnection;
  context: OrgContext;
  setSession: (session: AuthSession) => void;
  setUser: (user: SessionUser) => void;
  setContext: (value: OrgContext) => void;
  addToast: (message: string, type?: Toast["type"]) => void;
  onSwitch: () => void;
}) {
  const change = useAdminMutation(connection);
  const switchActiveOrg = async (orgId: number) => {
    if (!session || orgId === context.activeOrgId || change.busy) return;
    const data = await change.submit<SwitchReply>("POST", "/api/v1/auth/switch-org", { org_id: orgId },
      (value) => !!value.access_token && value.org?.id === orgId && value.user?.id === session.user.id
        && Number.isSafeInteger(value.expires_at) && value.expires_at > Date.now() / 1000);
    if (!data) return;
    const user: SessionUser = {
      id: data.user.id, name: data.user.name, email: data.user.email, role: data.user.role, createdAt: data.user.created_at,
    };
    const org = data.org;
    onSwitch();
    setSession({ accessToken: data.access_token, expiresAt: data.expires_at, tokenType: "bearer", user });
    setUser(user);
    setContext({
      orgs: context.orgs.some((item) => item.id === orgId)
        ? context.orgs.map((item) => item.id === orgId ? org : item)
        : [...context.orgs, org],
      activeOrgId: org.id, activeOrgRole: org.role,
    });
    addToast("已切换到「" + org.name + "」", "success");
  };
  return { switchActiveOrg, orgSwitchBusy: change.busy, switchError: change.error };
}

type Organizations = { items: OrgListItem[] };
type Members = { items: OrgMemberItem[] };
type Provider = { item: SsoConfigItem | null };

function validOrgs(data: unknown) {
  const rows = (data as Organizations | null)?.items;
  return Array.isArray(rows) && rows.every((row) => Number.isSafeInteger(row?.id)
    && typeof row.name === "string" && typeof row.slug === "string");
}
function validMembers(data: unknown) {
  const rows = (data as Members | null)?.items;
  return Array.isArray(rows) && rows.every((row) => Number.isSafeInteger(row?.user_id)
    && typeof row.email === "string" && typeof row.org_role === "string");
}
function validSso(data: unknown) {
  const row = (data as Provider | null)?.item;
  return row === null || (Number.isSafeInteger(row?.org_id) && typeof row?.provider_name === "string"
    && typeof row.issuer_url === "string" && typeof row.enabled === "boolean");
}

export function useOrgs(connection: AdminConnection, context: OrgContext, hasConsoleToken: boolean) {
  const list = useAdminResource<Organizations>(connection, "/api/v1/orgs", validOrgs);
  const [selection, setSelection] = useState<number | null>(null);
  const orgs = list.data?.items ?? [];
  // Console credentials are scoped to the active organization. Only a
  // platform connection can inspect other organizations without switching.
  const current = hasConsoleToken
    ? orgs.find((org) => org.id === context.activeOrgId)
    : orgs.find((org) => org.id === selection) ?? orgs[0];
  const owner = !hasConsoleToken || current?.role === "owner";
  const editable = owner || current?.role === "admin";
  const path = "/api/v1/orgs/" + current?.id;
  const members = useAdminResource<Members>(current ? connection : null, path + "/members", validMembers);
  const provider = useAdminResource<Provider>(current && editable ? connection : null, path + "/sso", validSso);
  const change = useAdminMutation(connection);
  return { list, orgs, current, setSelection, owner, editable, members, provider, change, path };
}
