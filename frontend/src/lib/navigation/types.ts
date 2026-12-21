// Navigation model shared by the four products (one file per product in this folder, resolved by resolve.ts).
// Navigation only shapes the interface: every API route checks product access and permissions for itself
// (backend/app/products.py, app/access/rbac.py, app/sim/rbac.py).

export interface NavItem {
  to: string;            // route, optionally with ?tab= for a tab of a page
  label: string;
  icon: string;          // key of ICONS (components/Sidebar.tsx)
  end?: boolean;         // active only on the exact path
  primary?: boolean;     // highlighted when the path matches but no item's ?tab does
  badge?: string;        // open-count badge key (Sidebar)
  admin?: boolean;       // administrators only
  permission?: string;   // an NMS / SIM permission the account needs (/auth/me "permissions")
  feature?: string;      // a server feature that must be on (/auth/me "features"); off = entry hidden
  description?: string;
}

export interface NavGroup { title: string; items: NavItem[] }

/** What an account may see: the parts of /auth/me navigation needs. */
export interface NavAccess { role: string; permissions?: string[]; features?: Record<string, boolean> }
