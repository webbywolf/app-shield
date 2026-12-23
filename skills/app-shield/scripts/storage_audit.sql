-- app-shield: object-storage audit for Supabase Storage (read-only).
--
-- UNVERIFIED: this file was not executed by the skill's tests, because the
-- tests run on plain PostgreSQL, which has no `storage` schema. The column
-- names (storage.buckets.public, file_size_limit, allowed_mime_types) come
-- from the Supabase Storage documentation; check them in your project first:
--   select column_name from information_schema.columns
--   where table_schema = 'storage' and table_name = 'buckets';
--
-- Run it in the SQL editor of your own project.

-- 1. Buckets that anyone can read by URL, and buckets without upload limits.
SELECT id AS bucket,
       public AS readable_by_anyone,
       file_size_limit,
       allowed_mime_types,
       CASE
         WHEN public THEN 'review: every object is readable without a session'
         WHEN file_size_limit IS NULL OR allowed_mime_types IS NULL
           THEN 'review: no size or type limit on uploads'
         ELSE 'ok'
       END AS note
FROM storage.buckets
ORDER BY public DESC, id;

-- 2. Policies on storage.objects. A policy that does not name a bucket and an
--    owner check applies to every bucket.
SELECT policyname, cmd, roles, qual AS using_expr, with_check,
       CASE
         WHEN lower(btrim(coalesce(qual, with_check, ''), '() ')) = 'true' THEN 'HIGH: condition is true'
         WHEN coalesce(qual, '') || coalesce(with_check, '') NOT LIKE '%bucket_id%' THEN 'review: no bucket_id in the condition'
         WHEN coalesce(qual, '') || coalesce(with_check, '') NOT LIKE '%auth.uid()%'
              AND roles && ARRAY['authenticated', 'anon', 'public']::name[] THEN 'review: no owner check'
         ELSE 'ok'
       END AS note
FROM pg_policies
WHERE schemaname = 'storage' AND tablename = 'objects'
ORDER BY note, policyname;
