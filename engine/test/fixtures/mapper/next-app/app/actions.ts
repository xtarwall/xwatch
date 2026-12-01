"use server";
export async function saveProfile(form: FormData) { // @route
  return form.get("name");
}
export async function deleteAccount() { // @route
  return true;
}
