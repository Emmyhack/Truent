import { HomePage } from '@/components/home/HomePage'

/**
 * The auth proxy sends signed-out visitors of protected pages here with
 * `?callbackUrl=…`. Reading it on the server lets the sign-in dialog render
 * already open, with no flash of the landing page.
 */
export default async function Page({
  searchParams,
}: {
  searchParams: Promise<Record<string, string | string[] | undefined>>
}) {
  const { callbackUrl } = await searchParams
  return <HomePage sentToSignIn={callbackUrl !== undefined} />
}
