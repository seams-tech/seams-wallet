/** The build loads a stylesheet as its text. */
declare module '*.css' {
  const text: string;
  export default text;
}
