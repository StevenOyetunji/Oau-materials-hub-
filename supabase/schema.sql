-- ============================================================================
-- OAU MATERIALS HUB - SUPABASE POSTGRESQL SCHEMA & SECURITY POLICIES
-- ============================================================================
-- Architecture highlights:
--   1. Strict Level & Department Isolation via Row-Level Security (RLS).
--   2. Class Rep moderation workflow (pending -> approved / rejected).
--   3. 2-uploads-per-calendar-day limit (Africa/Lagos) enforced via trigger + lock.
--   4. 6-free-lifetime-download gate enforced via atomic SECURITY DEFINER RPC.
--   5. Partially-anonymous reviews: masked for peers, revealed to Class Rep.
--   6. Private Supabase Storage bucket policies mirroring DB access & quota.
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- ----------------------------------------------------------------------------
-- 1. CUSTOM ENUM TYPES
-- ----------------------------------------------------------------------------
DO $$ BEGIN
    CREATE TYPE public.user_role AS ENUM ('student', 'class_rep_admin', 'super_admin');
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$ BEGIN
    CREATE TYPE public.academic_level AS ENUM ('100L', '200L', '300L', '400L', '500L');
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$ BEGIN
    CREATE TYPE public.material_type AS ENUM ('lecture_note', 'past_question', 'manual');
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$ BEGIN
    CREATE TYPE public.material_status AS ENUM ('pending', 'approved', 'rejected');
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$ BEGIN
    CREATE TYPE public.file_format AS ENUM ('pdf', 'docx', 'pptx');
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

-- ----------------------------------------------------------------------------
-- 2. TABLES
-- ----------------------------------------------------------------------------

-- 2.1 Departments (Obafemi Awolowo University faculties & departments)
CREATE TABLE IF NOT EXISTS public.departments (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    code        TEXT NOT NULL UNIQUE,
    name        TEXT NOT NULL,
    faculty     TEXT NOT NULL,
    max_level   public.academic_level NOT NULL DEFAULT '500L',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 2.2 User Profiles (1-to-1 with auth.users)
CREATE TABLE IF NOT EXISTS public.profiles (
    id                      UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
    full_name               TEXT NOT NULL CHECK (char_length(trim(full_name)) >= 2),
    email                   TEXT NOT NULL UNIQUE,
    matric_number           TEXT,
    department_id           UUID NOT NULL REFERENCES public.departments(id),
    level                   public.academic_level NOT NULL,
    role                    public.user_role NOT NULL DEFAULT 'student',
    downloads_used_count    INTEGER NOT NULL DEFAULT 0 CHECK (downloads_used_count >= 0),
    free_download_limit     INTEGER NOT NULL DEFAULT 6 CHECK (free_download_limit >= 0),
    is_subscribed           BOOLEAN NOT NULL DEFAULT false,
    subscription_expires_at TIMESTAMPTZ,
    paystack_reference      TEXT,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_profiles_dept_level
    ON public.profiles (department_id, level);

-- 2.3 Course Materials
CREATE TABLE IF NOT EXISTS public.materials (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    department_id     UUID NOT NULL REFERENCES public.departments(id),
    level             public.academic_level NOT NULL,
    course_code       TEXT NOT NULL CHECK (course_code ~ '^[A-Z]{3}\s?[0-9]{3}$'),
    title             TEXT NOT NULL CHECK (char_length(trim(title)) BETWEEN 3 AND 160),
    description       TEXT,
    material_type     public.material_type NOT NULL,
    file_format       public.file_format NOT NULL,
    storage_path      TEXT NOT NULL UNIQUE,
    file_size_bytes   BIGINT NOT NULL CHECK (file_size_bytes > 0 AND file_size_bytes <= 52428800), -- 50 MB max
    uploaded_by       UUID NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
    status            public.material_status NOT NULL DEFAULT 'pending',
    reviewed_by       UUID REFERENCES public.profiles(id) ON DELETE SET NULL,
    reviewed_at       TIMESTAMPTZ,
    rejection_reason  TEXT,
    download_count    INTEGER NOT NULL DEFAULT 0 CHECK (download_count >= 0),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_materials_dept_level_status
    ON public.materials (department_id, level, status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_materials_uploader_created
    ON public.materials (uploaded_by, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_materials_course_code
    ON public.materials (course_code);

-- 2.4 Download Logs (tracks each user's unlocked/downloaded materials)
CREATE TABLE IF NOT EXISTS public.download_logs (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id        UUID NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
    material_id    UUID NOT NULL REFERENCES public.materials(id) ON DELETE CASCADE,
    downloaded_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_download_logs_user_material
    ON public.download_logs (user_id, material_id);

-- 2.5 Material Reviews & Comments
CREATE TABLE IF NOT EXISTS public.material_reviews (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    material_id UUID NOT NULL REFERENCES public.materials(id) ON DELETE CASCADE,
    user_id     UUID NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
    rating      SMALLINT NOT NULL CHECK (rating BETWEEN 1 AND 5),
    comment     TEXT NOT NULL CHECK (char_length(trim(comment)) BETWEEN 2 AND 1000),
    is_flagged  BOOLEAN NOT NULL DEFAULT false,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_material_review_per_user UNIQUE (material_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_material_reviews_material_created
    ON public.material_reviews (material_id, created_at DESC);

-- 2.6 Level Announcements (Class Rep Noticeboard per department & level)
CREATE TABLE IF NOT EXISTS public.level_announcements (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    department_id UUID NOT NULL REFERENCES public.departments(id),
    level         public.academic_level NOT NULL,
    author_id     UUID NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
    title         TEXT NOT NULL CHECK (char_length(trim(title)) BETWEEN 3 AND 120),
    message       TEXT NOT NULL CHECK (char_length(trim(message)) BETWEEN 3 AND 1000),
    is_pinned     BOOLEAN NOT NULL DEFAULT true,
    expires_at    TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_announcements_dept_level
    ON public.level_announcements (department_id, level, is_pinned DESC, created_at DESC);

-- 2.7 Paystack Subscription Transactions (Server-verified payment audit log)
CREATE TABLE IF NOT EXISTS public.subscription_transactions (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             UUID NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
    paystack_reference  TEXT NOT NULL UNIQUE,
    amount_kobo         INTEGER NOT NULL CHECK (amount_kobo > 0),
    currency            TEXT NOT NULL DEFAULT 'NGN',
    status              TEXT NOT NULL CHECK (status IN ('pending', 'success', 'failed')),
    verified_at         TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ----------------------------------------------------------------------------
-- 3. HELPER FUNCTIONS (SECURITY DEFINER to prevent RLS recursion)
-- ----------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION public.current_user_role()
RETURNS public.user_role
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT role FROM public.profiles WHERE id = auth.uid();
$$;

CREATE OR REPLACE FUNCTION public.current_user_department_id()
RETURNS UUID
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT department_id FROM public.profiles WHERE id = auth.uid();
$$;

CREATE OR REPLACE FUNCTION public.current_user_level()
RETURNS public.academic_level
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT level FROM public.profiles WHERE id = auth.uid();
$$;

CREATE OR REPLACE FUNCTION public.is_super_admin()
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT EXISTS (
        SELECT 1 FROM public.profiles
        WHERE id = auth.uid() AND role = 'super_admin'
    );
$$;

CREATE OR REPLACE FUNCTION public.is_class_rep_for(p_dept_id UUID, p_level public.academic_level)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT EXISTS (
        SELECT 1 FROM public.profiles
        WHERE id = auth.uid()
          AND role = 'class_rep_admin'
          AND department_id = p_dept_id
          AND level = p_level
    );
$$;

CREATE OR REPLACE FUNCTION public.has_active_subscription(p_user_id UUID DEFAULT auth.uid())
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT EXISTS (
        SELECT 1 FROM public.profiles
        WHERE id = p_user_id
          AND is_subscribed = true
          AND (subscription_expires_at IS NULL OR subscription_expires_at > now())
    );
$$;

CREATE OR REPLACE FUNCTION public.can_upload_material_today(p_user_id UUID DEFAULT auth.uid())
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT public.is_super_admin() OR (
        SELECT COUNT(*)
        FROM public.materials
        WHERE uploaded_by = p_user_id
          AND (created_at AT TIME ZONE 'Africa/Lagos')::date = (now() AT TIME ZONE 'Africa/Lagos')::date
    ) < 2;
$$;

-- ----------------------------------------------------------------------------
-- 4. TRIGGERS & BUSINESS CONSTRAINTS
-- ----------------------------------------------------------------------------

-- 4.1 Automatic updated_at timestamp
CREATE OR REPLACE FUNCTION public.set_updated_at()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    NEW.updated_at := now();
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_profiles_updated_at ON public.profiles;
CREATE TRIGGER trg_profiles_updated_at
    BEFORE UPDATE ON public.profiles
    FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

DROP TRIGGER IF EXISTS trg_materials_updated_at ON public.materials;
CREATE TRIGGER trg_materials_updated_at
    BEFORE UPDATE ON public.materials
    FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

DROP TRIGGER IF EXISTS trg_reviews_updated_at ON public.material_reviews;
CREATE TRIGGER trg_reviews_updated_at
    BEFORE UPDATE ON public.material_reviews
    FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

DROP TRIGGER IF EXISTS trg_announcements_updated_at ON public.level_announcements;
CREATE TRIGGER trg_announcements_updated_at
    BEFORE UPDATE ON public.level_announcements
    FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

-- 4.2 Auto-create profile when a user signs up via Supabase Auth
-- Expects user_metadata: full_name, department_id, level, (optional) matric_number
CREATE OR REPLACE FUNCTION public.handle_new_user()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_full_name     TEXT;
    v_dept_id       UUID;
    v_level         public.academic_level;
    v_matric        TEXT;
BEGIN
    v_full_name := COALESCE(NULLIF(trim(NEW.raw_user_meta_data ->> 'full_name'), ''), 'OAU Student');
    v_dept_id   := NULLIF(trim(NEW.raw_user_meta_data ->> 'department_id'), '')::UUID;
    v_level     := NULLIF(trim(NEW.raw_user_meta_data ->> 'level'), '')::public.academic_level;
    v_matric    := NULLIF(trim(NEW.raw_user_meta_data ->> 'matric_number'), '');

    IF v_dept_id IS NULL OR v_level IS NULL THEN
        RAISE EXCEPTION 'SIGNUP_METADATA_REQUIRED: department_id and level are required during registration.';
    END IF;

    INSERT INTO public.profiles (
        id, full_name, email, matric_number, department_id, level,
        role, downloads_used_count, free_download_limit, is_subscribed
    ) VALUES (
        NEW.id, v_full_name, NEW.email, v_matric, v_dept_id, v_level,
        'student', 0, 6, false
    );

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS on_auth_user_created ON auth.users;
CREATE TRIGGER on_auth_user_created
    AFTER INSERT ON auth.users
    FOR EACH ROW EXECUTE FUNCTION public.handle_new_user();

-- 4.3 Prevent students from self-escalating role, quota, subscription, or level
CREATE OR REPLACE FUNCTION public.guard_profile_sensitive_columns()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
    -- Allow internal/service_role or super_admin mutations
    IF auth.uid() IS NULL OR current_setting('role', true) = 'service_role' OR public.is_super_admin() THEN
        RETURN NEW;
    END IF;

    IF NEW.role IS DISTINCT FROM OLD.role
       OR NEW.downloads_used_count IS DISTINCT FROM OLD.downloads_used_count
       OR NEW.free_download_limit IS DISTINCT FROM OLD.free_download_limit
       OR NEW.is_subscribed IS DISTINCT FROM OLD.is_subscribed
       OR NEW.subscription_expires_at IS DISTINCT FROM OLD.subscription_expires_at
       OR NEW.paystack_reference IS DISTINCT FROM OLD.paystack_reference
       OR NEW.department_id IS DISTINCT FROM OLD.department_id
       OR NEW.level IS DISTINCT FROM OLD.level
       OR NEW.email IS DISTINCT FROM OLD.email THEN
        RAISE EXCEPTION 'FORBIDDEN_PROFILE_MUTATION: Sensitive profile fields cannot be modified directly.';
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_guard_profile_columns ON public.profiles;
CREATE TRIGGER trg_guard_profile_columns
    BEFORE UPDATE ON public.profiles
    FOR EACH ROW EXECUTE FUNCTION public.guard_profile_sensitive_columns();

-- 4.4 Normalize course code & enforce 2 uploads per calendar day (Africa/Lagos)
CREATE OR REPLACE FUNCTION public.enforce_daily_upload_limit()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_today_count INTEGER;
    v_role        public.user_role;
BEGIN
    -- Normalize course_code (e.g. 'cyb201' -> 'CYB 201')
    NEW.course_code := regexp_replace(upper(trim(NEW.course_code)), '^([A-Z]{3})\s*([0-9]{3})$', '\1 \2');

    -- Transaction-scoped advisory lock per uploader prevents concurrent race conditions
    PERFORM pg_advisory_xact_lock(hashtext(NEW.uploaded_by::text));

    SELECT role INTO v_role FROM public.profiles WHERE id = NEW.uploaded_by;

    IF v_role IS DISTINCT FROM 'super_admin' THEN
        SELECT COUNT(*)
        INTO v_today_count
        FROM public.materials
        WHERE uploaded_by = NEW.uploaded_by
          AND (created_at AT TIME ZONE 'Africa/Lagos')::date = (now() AT TIME ZONE 'Africa/Lagos')::date;

        IF v_today_count >= 2 THEN
            RAISE EXCEPTION 'DAILY_UPLOAD_LIMIT_EXCEEDED: You have reached the maximum of 2 course material uploads for today.';
        END IF;
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_enforce_daily_upload_limit ON public.materials;
CREATE TRIGGER trg_enforce_daily_upload_limit
    BEFORE INSERT ON public.materials
    FOR EACH ROW EXECUTE FUNCTION public.enforce_daily_upload_limit();

-- 4.5 Guard material updates (only status/moderation fields by Class Rep or Super Admin)
CREATE OR REPLACE FUNCTION public.guard_material_update()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
    IF public.is_super_admin() OR auth.uid() IS NULL OR current_setting('role', true) = 'service_role' THEN
        RETURN NEW;
    END IF;

    -- Class Rep moderation path
    IF public.is_class_rep_for(OLD.department_id, OLD.level) THEN
        IF NEW.department_id IS DISTINCT FROM OLD.department_id
           OR NEW.level IS DISTINCT FROM OLD.level
           OR NEW.storage_path IS DISTINCT FROM OLD.storage_path
           OR NEW.file_size_bytes IS DISTINCT FROM OLD.file_size_bytes
           OR NEW.uploaded_by IS DISTINCT FROM OLD.uploaded_by
           OR NEW.download_count IS DISTINCT FROM OLD.download_count THEN
            RAISE EXCEPTION 'FORBIDDEN_MATERIAL_MUTATION: Immutable material attributes cannot be changed.';
        END IF;

        IF NEW.status IS DISTINCT FROM OLD.status THEN
            NEW.reviewed_by := auth.uid();
            NEW.reviewed_at := now();
        END IF;

        RETURN NEW;
    END IF;

    RAISE EXCEPTION 'FORBIDDEN_MATERIAL_MUTATION: Only assigned Class Reps can moderate materials.';
END;
$$;

DROP TRIGGER IF EXISTS trg_guard_material_update ON public.materials;
CREATE TRIGGER trg_guard_material_update
    BEFORE UPDATE ON public.materials
    FOR EACH ROW EXECUTE FUNCTION public.guard_material_update();

-- ----------------------------------------------------------------------------
-- 5. ROW-LEVEL SECURITY (RLS) POLICIES
-- ----------------------------------------------------------------------------

ALTER TABLE public.departments ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.materials ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.download_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.material_reviews ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.level_announcements ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.subscription_transactions ENABLE ROW LEVEL SECURITY;

-- 5.1 Departments: Publicly readable for signup dropdown; Super Admin manages
DROP POLICY IF EXISTS "departments_select_all" ON public.departments;
CREATE POLICY "departments_select_all" ON public.departments
    FOR SELECT TO anon, authenticated
    USING (true);

DROP POLICY IF EXISTS "departments_admin_all" ON public.departments;
CREATE POLICY "departments_admin_all" ON public.departments
    FOR ALL TO authenticated
    USING (public.is_super_admin())
    WITH CHECK (public.is_super_admin());

-- 5.2 Profiles: Own profile + Class Rep for same (dept, level) + Super Admin
DROP POLICY IF EXISTS "profiles_select_isolated" ON public.profiles;
CREATE POLICY "profiles_select_isolated" ON public.profiles
    FOR SELECT TO authenticated
    USING (
        id = auth.uid()
        OR public.is_class_rep_for(department_id, level)
        OR public.is_super_admin()
    );

DROP POLICY IF EXISTS "profiles_update_own" ON public.profiles;
CREATE POLICY "profiles_update_own" ON public.profiles
    FOR UPDATE TO authenticated
    USING (id = auth.uid() OR public.is_super_admin())
    WITH CHECK (id = auth.uid() OR public.is_super_admin());

-- 5.3 Materials: Strict level isolation & pending visibility isolation
DROP POLICY IF EXISTS "materials_select_isolated" ON public.materials;
CREATE POLICY "materials_select_isolated" ON public.materials
    FOR SELECT TO authenticated
    USING (
        public.is_super_admin()
        OR public.is_class_rep_for(department_id, level)
        OR uploaded_by = auth.uid()
        OR (
            status = 'approved'
            AND department_id = public.current_user_department_id()
            AND level = public.current_user_level()
        )
    );

DROP POLICY IF EXISTS "materials_insert_own_level" ON public.materials;
CREATE POLICY "materials_insert_own_level" ON public.materials
    FOR INSERT TO authenticated
    WITH CHECK (
        uploaded_by = auth.uid()
        AND department_id = public.current_user_department_id()
        AND level = public.current_user_level()
        AND status = 'pending'
        AND reviewed_by IS NULL
        AND reviewed_at IS NULL
    );

DROP POLICY IF EXISTS "materials_update_class_rep" ON public.materials;
CREATE POLICY "materials_update_class_rep" ON public.materials
    FOR UPDATE TO authenticated
    USING (
        public.is_class_rep_for(department_id, level)
        OR public.is_super_admin()
    )
    WITH CHECK (
        public.is_class_rep_for(department_id, level)
        OR public.is_super_admin()
    );

DROP POLICY IF EXISTS "materials_delete_authorized" ON public.materials;
CREATE POLICY "materials_delete_authorized" ON public.materials
    FOR DELETE TO authenticated
    USING (
        (uploaded_by = auth.uid() AND status = 'pending')
        OR public.is_class_rep_for(department_id, level)
        OR public.is_super_admin()
    );

-- 5.4 Download Logs: User can read own logs; mutations exclusively via RPC
DROP POLICY IF EXISTS "download_logs_select_own" ON public.download_logs;
CREATE POLICY "download_logs_select_own" ON public.download_logs
    FOR SELECT TO authenticated
    USING (user_id = auth.uid() OR public.is_super_admin());

-- 5.5 Material Reviews:
-- Base table SELECT is restricted to own reviews, Class Rep of that (dept, level), or Super Admin.
-- All peers MUST read via public.material_reviews_view which enforces conditional anonymity.
DROP POLICY IF EXISTS "reviews_select_privileged_or_own" ON public.material_reviews;
CREATE POLICY "reviews_select_privileged_or_own" ON public.material_reviews
    FOR SELECT TO authenticated
    USING (
        user_id = auth.uid()
        OR public.is_super_admin()
        OR EXISTS (
            SELECT 1 FROM public.materials m
            WHERE m.id = material_reviews.material_id
              AND public.is_class_rep_for(m.department_id, m.level)
        )
    );

DROP POLICY IF EXISTS "reviews_insert_own_level_approved" ON public.material_reviews;
CREATE POLICY "reviews_insert_own_level_approved" ON public.material_reviews
    FOR INSERT TO authenticated
    WITH CHECK (
        user_id = auth.uid()
        AND EXISTS (
            SELECT 1 FROM public.materials m
            WHERE m.id = material_reviews.material_id
              AND m.status = 'approved'
              AND m.department_id = public.current_user_department_id()
              AND m.level = public.current_user_level()
        )
    );

DROP POLICY IF EXISTS "reviews_update_own" ON public.material_reviews;
CREATE POLICY "reviews_update_own" ON public.material_reviews
    FOR UPDATE TO authenticated
    USING (
        user_id = auth.uid()
        OR public.is_super_admin()
        OR EXISTS (
            SELECT 1 FROM public.materials m
            WHERE m.id = material_reviews.material_id
              AND public.is_class_rep_for(m.department_id, m.level)
        )
    )
    WITH CHECK (
        user_id = auth.uid()
        OR public.is_super_admin()
        OR EXISTS (
            SELECT 1 FROM public.materials m
            WHERE m.id = material_reviews.material_id
              AND public.is_class_rep_for(m.department_id, m.level)
        )
    );

DROP POLICY IF EXISTS "reviews_delete_authorized" ON public.material_reviews;
CREATE POLICY "reviews_delete_authorized" ON public.material_reviews
    FOR DELETE TO authenticated
    USING (
        user_id = auth.uid()
        OR public.is_super_admin()
        OR EXISTS (
            SELECT 1 FROM public.materials m
            WHERE m.id = material_reviews.material_id
              AND public.is_class_rep_for(m.department_id, m.level)
        )
    );

-- 5.6 Level Announcements (Class Rep Noticeboard)
DROP POLICY IF EXISTS "announcements_select_isolated" ON public.level_announcements;
CREATE POLICY "announcements_select_isolated" ON public.level_announcements
    FOR SELECT TO authenticated
    USING (
        public.is_super_admin()
        OR (
            department_id = public.current_user_department_id()
            AND level = public.current_user_level()
        )
    );

DROP POLICY IF EXISTS "announcements_manage_class_rep" ON public.level_announcements;
CREATE POLICY "announcements_manage_class_rep" ON public.level_announcements
    FOR ALL TO authenticated
    USING (
        public.is_class_rep_for(department_id, level)
        OR public.is_super_admin()
    )
    WITH CHECK (
        author_id = auth.uid()
        AND (
            public.is_class_rep_for(department_id, level)
            OR public.is_super_admin()
        )
    );

-- 5.7 Subscription Transactions: Users read own payment records; server writes
DROP POLICY IF EXISTS "subscriptions_select_own" ON public.subscription_transactions;
CREATE POLICY "subscriptions_select_own" ON public.subscription_transactions
    FOR SELECT TO authenticated
    USING (user_id = auth.uid() OR public.is_super_admin());

-- ----------------------------------------------------------------------------
-- 6. CONDITIONAL ANONYMITY VIEW FOR MATERIAL REVIEWS
-- ----------------------------------------------------------------------------
-- Runs with owner privileges (security_invoker = false, security_barrier = true)
-- so it can resolve author metadata from profiles while strictly masking identity
-- from regular students and exposing Full Name + Email + Matric to the assigned
-- Class Rep Admin of that exact (department_id, level).

CREATE OR REPLACE VIEW public.material_reviews_view
WITH (security_barrier = true)
AS
SELECT
    r.id,
    r.material_id,
    r.rating,
    r.comment,
    r.is_flagged,
    r.created_at,
    r.updated_at,
    (r.user_id = auth.uid()) AS is_own_review,
    (
        public.is_class_rep_for(m.department_id, m.level)
        OR public.is_super_admin()
    ) AS is_moderator_view,
    CASE
        WHEN public.is_class_rep_for(m.department_id, m.level) OR public.is_super_admin()
            THEN p.full_name
        WHEN r.user_id = auth.uid()
            THEN p.full_name || ' (You)'
        ELSE 'Anonymous Student'
    END AS display_name,
    CASE
        WHEN public.is_class_rep_for(m.department_id, m.level) OR public.is_super_admin()
            THEN p.email
        ELSE NULL
    END AS author_email,
    CASE
        WHEN public.is_class_rep_for(m.department_id, m.level) OR public.is_super_admin()
            THEN p.matric_number
        ELSE NULL
    END AS author_matric,
    CASE
        WHEN public.is_class_rep_for(m.department_id, m.level) OR public.is_super_admin() OR r.user_id = auth.uid()
            THEN r.user_id
        ELSE NULL
    END AS author_id
FROM public.material_reviews r
JOIN public.materials m ON m.id = r.material_id
JOIN public.profiles p ON p.id = r.user_id
WHERE
    public.is_super_admin()
    OR public.is_class_rep_for(m.department_id, m.level)
    OR (
        m.status = 'approved'
        AND m.department_id = public.current_user_department_id()
        AND m.level = public.current_user_level()
    );

GRANT SELECT ON public.material_reviews_view TO authenticated;

-- ----------------------------------------------------------------------------
-- 7. RPC FUNCTIONS (6-DOWNLOAD QUOTA GATE, UPLOAD QUOTA, PAYSTACK ACTIVATION)
-- ----------------------------------------------------------------------------

-- 7.1 Check how many uploads the current user has left today (Africa/Lagos)
CREATE OR REPLACE FUNCTION public.get_daily_upload_quota()
RETURNS JSONB
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_uid        UUID := auth.uid();
    v_used_today INTEGER := 0;
BEGIN
    IF v_uid IS NULL THEN
        RAISE EXCEPTION 'UNAUTHORIZED';
    END IF;

    SELECT COUNT(*)
    INTO v_used_today
    FROM public.materials
    WHERE uploaded_by = v_uid
      AND (created_at AT TIME ZONE 'Africa/Lagos')::date = (now() AT TIME ZONE 'Africa/Lagos')::date;

    RETURN jsonb_build_object(
        'uploads_today', v_used_today,
        'daily_limit', 2,
        'remaining_today', GREATEST(0, 2 - v_used_today)
    );
END;
$$;

-- 7.2 Pre-flight download eligibility check (before hitting Storage / Paywall)
CREATE OR REPLACE FUNCTION public.check_download_eligibility(p_material_id UUID)
RETURNS JSONB
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_uid                UUID := auth.uid();
    v_profile            public.profiles%ROWTYPE;
    v_material           public.materials%ROWTYPE;
    v_already_downloaded BOOLEAN := false;
    v_is_subscribed      BOOLEAN := false;
    v_eligible           BOOLEAN := false;
    v_reason             TEXT := 'ELIGIBLE';
BEGIN
    IF v_uid IS NULL THEN
        RAISE EXCEPTION 'UNAUTHORIZED';
    END IF;

    SELECT * INTO v_profile FROM public.profiles WHERE id = v_uid;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'PROFILE_NOT_FOUND';
    END IF;

    SELECT * INTO v_material FROM public.materials WHERE id = p_material_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'MATERIAL_NOT_FOUND';
    END IF;

    -- Level isolation check
    IF v_profile.role <> 'super_admin'
       AND NOT (v_profile.role = 'class_rep_admin' AND v_profile.department_id = v_material.department_id AND v_profile.level = v_material.level)
       AND (
           v_material.status <> 'approved'
           OR v_material.department_id <> v_profile.department_id
           OR v_material.level <> v_profile.level
       ) THEN
        RETURN jsonb_build_object(
            'eligible', false,
            'reason', 'LEVEL_ISOLATION_DENIED',
            'downloads_used_count', v_profile.downloads_used_count,
            'free_download_limit', v_profile.free_download_limit,
            'is_subscribed', false,
            'already_downloaded', false
        );
    END IF;

    v_is_subscribed := v_profile.is_subscribed
        AND (v_profile.subscription_expires_at IS NULL OR v_profile.subscription_expires_at > now());

    SELECT EXISTS (
        SELECT 1 FROM public.download_logs
        WHERE user_id = v_uid AND material_id = p_material_id
    ) INTO v_already_downloaded;

    IF v_is_subscribed OR v_already_downloaded OR v_profile.downloads_used_count < v_profile.free_download_limit THEN
        v_eligible := true;
        v_reason := 'ELIGIBLE';
    ELSE
        v_eligible := false;
        v_reason := 'PAYWALL_REQUIRED';
    END IF;

    RETURN jsonb_build_object(
        'eligible', v_eligible,
        'reason', v_reason,
        'downloads_used_count', v_profile.downloads_used_count,
        'free_download_limit', v_profile.free_download_limit,
        'is_subscribed', v_is_subscribed,
        'already_downloaded', v_already_downloaded
    );
END;
$$;

-- 7.3 Atomic download completion & 6-download quota enforcement RPC
-- Called when a material download completes; locks profile row FOR UPDATE to prevent race conditions.
CREATE OR REPLACE FUNCTION public.record_material_download(p_material_id UUID)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_uid                UUID := auth.uid();
    v_profile            public.profiles%ROWTYPE;
    v_material           public.materials%ROWTYPE;
    v_already_downloaded BOOLEAN := false;
    v_is_subscribed      BOOLEAN := false;
    v_new_used_count     INTEGER;
BEGIN
    IF v_uid IS NULL THEN
        RAISE EXCEPTION 'UNAUTHORIZED';
    END IF;

    -- Lock user profile row atomically
    SELECT * INTO v_profile FROM public.profiles WHERE id = v_uid FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'PROFILE_NOT_FOUND';
    END IF;

    SELECT * INTO v_material FROM public.materials WHERE id = p_material_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'MATERIAL_NOT_FOUND';
    END IF;

    -- Enforce strict level & approval isolation
    IF v_profile.role <> 'super_admin'
       AND NOT (v_profile.role = 'class_rep_admin' AND v_profile.department_id = v_material.department_id AND v_profile.level = v_material.level)
       AND (
           v_material.status <> 'approved'
           OR v_material.department_id <> v_profile.department_id
           OR v_material.level <> v_profile.level
       ) THEN
        RAISE EXCEPTION 'LEVEL_ISOLATION_DENIED: You do not have permission to download this material.';
    END IF;

    v_is_subscribed := v_profile.is_subscribed
        AND (v_profile.subscription_expires_at IS NULL OR v_profile.subscription_expires_at > now());

    SELECT EXISTS (
        SELECT 1 FROM public.download_logs
        WHERE user_id = v_uid AND material_id = p_material_id
    ) INTO v_already_downloaded;

    -- Enforce 6-download paywall for unsubscribed users on new materials
    IF NOT v_is_subscribed AND NOT v_already_downloaded AND v_profile.downloads_used_count >= v_profile.free_download_limit THEN
        RAISE EXCEPTION 'PAYWALL_REQUIRED: Free lifetime download limit (% / %) reached. Please subscribe via Paystack.',
            v_profile.downloads_used_count, v_profile.free_download_limit;
    END IF;

    INSERT INTO public.download_logs (user_id, material_id)
    VALUES (v_uid, p_material_id);

    UPDATE public.materials
    SET download_count = download_count + 1
    WHERE id = p_material_id;

    v_new_used_count := v_profile.downloads_used_count;

    -- Increment free quota counter only for unsubscribed users downloading a new distinct material
    IF NOT v_is_subscribed AND NOT v_already_downloaded THEN
        v_new_used_count := v_profile.downloads_used_count + 1;
        UPDATE public.profiles
        SET downloads_used_count = v_new_used_count
        WHERE id = v_uid;
    END IF;

    RETURN jsonb_build_object(
        'downloads_used_count', v_new_used_count,
        'free_download_limit', v_profile.free_download_limit,
        'remaining_free_downloads', GREATEST(0, v_profile.free_download_limit - v_new_used_count),
        'is_subscribed', v_is_subscribed,
        'already_downloaded', v_already_downloaded
    );
END;
$$;

-- 7.4 Server-only Paystack subscription activation (invoked by Edge Function / service_role)
-- Prevents reference replay and cross-user reference hijacking.
CREATE OR REPLACE FUNCTION public.activate_paystack_subscription(
    p_user_id           UUID,
    p_paystack_ref      TEXT,
    p_amount_kobo       INTEGER,
    p_duration_days     INTEGER DEFAULT 180
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_tx public.subscription_transactions%ROWTYPE;
BEGIN
    IF auth.uid() IS NOT NULL AND current_setting('role', true) <> 'service_role' THEN
        RAISE EXCEPTION 'FORBIDDEN: Subscription activation must be server-verified.';
    END IF;

    SELECT * INTO v_tx
    FROM public.subscription_transactions
    WHERE paystack_reference = p_paystack_ref
    FOR UPDATE;

    IF FOUND THEN
        IF v_tx.user_id <> p_user_id THEN
            RAISE EXCEPTION 'FORBIDDEN_REFERENCE_MISMATCH: Payment reference belongs to another account.';
        END IF;
        -- Already verified once; return idempotently without extending expiry again
        IF v_tx.status = 'success' THEN
            RETURN;
        END IF;

        UPDATE public.subscription_transactions
        SET status = 'success',
            amount_kobo = p_amount_kobo,
            verified_at = now()
        WHERE id = v_tx.id;
    ELSE
        INSERT INTO public.subscription_transactions (
            user_id, paystack_reference, amount_kobo, currency, status, verified_at
        ) VALUES (
            p_user_id, p_paystack_ref, p_amount_kobo, 'NGN', 'success', now()
        );
    END IF;

    UPDATE public.profiles
    SET is_subscribed = true,
        paystack_reference = p_paystack_ref,
        subscription_expires_at = GREATEST(COALESCE(subscription_expires_at, now()), now()) + make_interval(days => p_duration_days)
    WHERE id = p_user_id;
END;
$$;

GRANT EXECUTE ON FUNCTION public.get_daily_upload_quota() TO authenticated;
GRANT EXECUTE ON FUNCTION public.check_download_eligibility(UUID) TO authenticated;
GRANT EXECUTE ON FUNCTION public.record_material_download(UUID) TO authenticated;
REVOKE ALL ON FUNCTION public.activate_paystack_subscription(UUID, TEXT, INTEGER, INTEGER) FROM PUBLIC, anon, authenticated;

-- ----------------------------------------------------------------------------
-- 8. SUPABASE STORAGE BUCKET & OBJECT RLS POLICIES
-- ----------------------------------------------------------------------------
-- Storage path convention: <department_id>/<level>/<uuid>.<ext>

INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
VALUES (
    'course-materials',
    'course-materials',
    false,
    52428800,
    ARRAY[
        'application/pdf',
        'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
        'application/vnd.openxmlformats-officedocument.presentationml.presentation'
    ]
)
ON CONFLICT (id) DO UPDATE SET
    public = EXCLUDED.public,
    file_size_limit = EXCLUDED.file_size_limit,
    allowed_mime_types = EXCLUDED.allowed_mime_types;

-- Upload: user can only upload to their own <department_id>/<level>/ prefix within daily quota
DROP POLICY IF EXISTS "storage_materials_insert_own_level" ON storage.objects;
CREATE POLICY "storage_materials_insert_own_level" ON storage.objects
    FOR INSERT TO authenticated
    WITH CHECK (
        bucket_id = 'course-materials'
        AND (storage.foldername(name))[1] = public.current_user_department_id()::text
        AND (storage.foldername(name))[2] = public.current_user_level()::text
        AND public.can_upload_material_today(auth.uid())
    );

-- Download: enforces level isolation + approval status + 6-download quota (or Class Rep moderation)
DROP POLICY IF EXISTS "storage_materials_select_gated" ON storage.objects;
CREATE POLICY "storage_materials_select_gated" ON storage.objects
    FOR SELECT TO authenticated
    USING (
        bucket_id = 'course-materials'
        AND (
            public.is_super_admin()
            OR EXISTS (
                SELECT 1
                FROM public.materials m
                JOIN public.profiles p ON p.id = auth.uid()
                WHERE m.storage_path = storage.objects.name
                  AND (
                      -- Class Rep reviewing or downloading within their (dept, level)
                      (p.role = 'class_rep_admin' AND p.department_id = m.department_id AND p.level = m.level)
                      -- Regular student downloading an approved material in their (dept, level) within quota
                      OR (
                          m.status = 'approved'
                          AND m.department_id = p.department_id
                          AND m.level = p.level
                          AND (
                              (p.is_subscribed = true AND (p.subscription_expires_at IS NULL OR p.subscription_expires_at > now()))
                              OR p.downloads_used_count < p.free_download_limit
                              OR EXISTS (
                                  SELECT 1 FROM public.download_logs dl
                                  WHERE dl.user_id = auth.uid() AND dl.material_id = m.id
                              )
                          )
                      )
                  )
            )
        )
    );

-- ----------------------------------------------------------------------------
-- 9. SEED DATA: OBAFEMI AWOLOWO UNIVERSITY (OAU) FACULTIES & DEPARTMENTS
-- ----------------------------------------------------------------------------
INSERT INTO public.departments (code, name, faculty, max_level) VALUES
    ('CSC', 'Computer Science and Engineering', 'Faculty of Technology', '500L'),
    ('CYB', 'Cyber Security', 'Faculty of Computing Science and Engineering', '400L'),
    ('SEN', 'Software Engineering', 'Faculty of Computing Science and Engineering', '400L'),
    ('IFS', 'Information Systems', 'Faculty of Computing Science and Engineering', '400L'),
    ('EEE', 'Electronic and Electrical Engineering', 'Faculty of Technology', '500L'),
    ('MEE', 'Mechanical Engineering', 'Faculty of Technology', '500L'),
    ('CVE', 'Civil Engineering', 'Faculty of Technology', '500L'),
    ('CHE', 'Chemical Engineering', 'Faculty of Technology', '500L'),
    ('MSE', 'Materials Science and Engineering', 'Faculty of Technology', '500L'),
    ('AGE', 'Agricultural and Environmental Engineering', 'Faculty of Technology', '500L'),
    ('FST', 'Food Science and Technology', 'Faculty of Technology', '500L'),
    ('STA', 'Statistics', 'Faculty of Science', '400L'),
    ('MTH', 'Mathematics', 'Faculty of Science', '400L'),
    ('PHY', 'Physics and Engineering Physics', 'Faculty of Science', '400L'),
    ('CHM', 'Chemistry', 'Faculty of Science', '400L'),
    ('BCH', 'Biochemistry and Molecular Biology', 'Faculty of Science', '400L'),
    ('MCB', 'Microbiology', 'Faculty of Science', '400L'),
    ('GLY', 'Geology', 'Faculty of Science', '400L'),
    ('ARC', 'Architecture', 'Faculty of Environmental Design and Management', '400L'),
    ('ECN', 'Economics', 'Faculty of Social Sciences', '400L'),
    ('ACC', 'Management and Accounting', 'Faculty of Administration', '400L'),
    ('LAW', 'Law', 'Faculty of Law', '500L'),
    ('PHA', 'Pharmacy', 'Faculty of Pharmacy', '500L'),
    ('MBB', 'Medicine and Surgery', 'College of Health Sciences', '500L')
ON CONFLICT (code) DO NOTHING;
