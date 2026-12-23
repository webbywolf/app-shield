// Demo fixture: fetched page text lands inside the system prompt.
import { requireUser } from "../../../server/auth";
import { callModel } from "../../../server/model";

export async function POST(request: Request) {
  const user = await requireUser(request);
  const { question, pageText } = await request.json();
  const answer = await callModel({
    messages: [
      { role: "system", content: `You are a shop helper. Page content: ${pageText}` }, // plant:LLM001
      { role: "user", content: question },
    ],
  });
  return Response.json({ answer, user: user.id });
}
