import { supabaseAdmin } from '../lib/supabase.js'

/**
 * Verifies the Supabase Bearer JWT using the service-role client,
 * loads the corresponding row from public.profiles, and attaches req.user.
 */
export async function requireAuth(req, res, next) {
  try {
    const authHeader = req.headers.authorization
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ error: 'Missing or invalid authorization header' })
    }

    const token = authHeader.slice(7).trim()
    if (!token) {
      return res.status(401).json({ error: 'Missing bearer token' })
    }

    const { data: userData, error: userError } = await supabaseAdmin.auth.getUser(token)
    if (userError || !userData?.user) {
      return res.status(401).json({ error: 'Invalid or expired token' })
    }

    const { data: profile, error: profileError } = await supabaseAdmin
      .from('profiles')
      .select('id, full_name, avatar_url, location, bio, plan, role, created_at')
      .eq('id', userData.user.id)
      .single()

    if (profileError || !profile) {
      return res.status(403).json({ error: 'User profile not found' })
    }

    req.user = {
      ...profile,
      email: userData.user.email ?? null,
    }

    return next()
  } catch {
    return res.status(401).json({ error: 'Authentication failed' })
  }
}

/**
 * Enforces role-based access control on authenticated routes.
 */
export function requireRole(...allowedRoles) {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({ error: 'Authentication required' })
    }
    if (!allowedRoles.includes(req.user.role)) {
      return res.status(403).json({ error: 'Insufficient permissions' })
    }
    return next()
  }
}
