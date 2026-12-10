export async function mockHandle<T>(): Promise<T> {
  throw new Error("Mock mode is disabled in production builds");
}

export default mockHandle;
