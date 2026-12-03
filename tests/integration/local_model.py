"""可选的回环模型实验。使用已下载的 Qwen 权重在本机生成工具调用。"""

import argparse
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import re
import sys
import time
import uuid


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--weights", type=Path, required=True)
    parser.add_argument("--port", type=int, default=0)
    args = parser.parse_args()
    # torch 和 transformers 仅用于这次可选实验，不是项目运行依赖。
    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer

    tokenizer = AutoTokenizer.from_pretrained(args.weights, local_files_only=True)
    model = (
        AutoModelForCausalLM.from_pretrained(args.weights, dtype=torch.bfloat16, local_files_only=True)
        .to("cuda")
        .eval()
    )

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            if self.path != "/v1/chat/completions":
                self.send_error(404)
                return
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 100000:
                self.send_error(413)
                return
            request = json.loads(self.rfile.read(size))
            messages = request["messages"]
            for m in messages:
                for call in m.get("tool_calls", []):
                    call["function"]["arguments"] = json.loads(call["function"]["arguments"])
            prompt = tokenizer.apply_chat_template(
                messages, tools=request["tools"], tokenize=False, add_generation_prompt=True
            )
            # 模拟兼容接口的 required 约束。模型按 logits 在本轮可用函数名中选择，参数自由生成。
            prefix = '<tool_call>\n{"name": "'
            names = [t["function"]["name"] for t in request["tools"]]
            choices = [
                tokenizer.encode(n, add_special_tokens=False) + [tokenizer.eos_token_id] for n in names
            ]
            inputs = tokenizer(prompt + prefix, return_tensors="pt").to(model.device)
            offset = inputs.input_ids.shape[1]

            def allowed_tokens(_, tokens):
                tail = tokens[offset:].tolist()
                return sorted(
                    {c[len(tail)] for c in choices if len(c) > len(tail) and c[: len(tail)] == tail}
                )

            start = time.monotonic()
            with torch.inference_mode():
                ids = model.generate(
                    **inputs,
                    do_sample=False,
                    max_new_tokens=max(map(len, choices)),
                    eos_token_id=tokenizer.eos_token_id,
                    prefix_allowed_tokens_fn=allowed_tokens,
                )
                name = tokenizer.decode(ids[0, offset:], skip_special_tokens=True)
                if name not in names:
                    raise ValueError("model selected an unavailable function")
                prefix += name + '", "arguments": '
                inputs = tokenizer(prompt + prefix, return_tensors="pt").to(model.device)
                spec = next(
                    t["function"]["parameters"]
                    for t in request["tools"]
                    if t["function"]["name"] == name
                )
                if not spec["properties"] and spec["additionalProperties"] is False:
                    # 本只读工具的 Schema 只允许 {}。按合法 token 解码，不接收模型指定的任务或窗口。
                    suffix = tokenizer.encode("{}}\n</tool_call>", add_special_tokens=False) + [
                        tokenizer.eos_token_id
                    ]
                    offset = inputs.input_ids.shape[1]
                    ids = model.generate(
                        **inputs,
                        do_sample=False,
                        max_new_tokens=len(suffix),
                        eos_token_id=tokenizer.eos_token_id,
                        prefix_allowed_tokens_fn=lambda _, seq: [suffix[len(seq) - offset]],
                    )
                else:
                    ids = model.generate(**inputs, do_sample=False, max_new_tokens=256)
            output = prefix + tokenizer.decode(
                ids[0, inputs.input_ids.shape[1] :], skip_special_tokens=True
            )
            generated = re.findall(r"<tool_call>\s*(.*?)\s*</tool_call>", output, re.S)
            calls = []
            for text in generated:
                call = json.loads(text)
                calls.append(
                    {
                        "id": uuid.uuid4().hex,
                        "type": "function",
                        "function": {"name": call["name"], "arguments": json.dumps(call["arguments"])},
                    }
                )
            print(
                json.dumps(
                    {
                        "allowed_names": names,
                        "generated": output,
                        "seconds": round(time.monotonic() - start, 3),
                    }
                ),
                file=sys.stderr,
                flush=True,
            )
            data = json.dumps(
                {
                    "model": "Qwen2.5-1.5B-Instruct",
                    "choices": [
                        {"message": {"role": "assistant", "content": None, "tool_calls": calls}}
                    ],
                }
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    with HTTPServer(("127.0.0.1", args.port), Handler) as server:
        print(f"http://127.0.0.1:{server.server_port}/v1", flush=True)
        server.serve_forever()


if __name__ == "__main__":
    main()
