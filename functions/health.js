/**
 * 内置同运行时业务函数示例：健康检查与实时运行指标
 */
export default async function healthFunction(_request, ctx) {
  return Response.json({
    ok: true,
    service: "edgeaegis",
    timestamp: new Date().toISOString(),
    stats: ctx.stats
  });
}
