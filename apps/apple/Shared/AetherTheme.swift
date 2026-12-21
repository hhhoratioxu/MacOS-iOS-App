import SwiftUI

enum AetherTheme {
    static let ink = Color(red: 0.07, green: 0.09, blue: 0.14)
    static let fog = Color(red: 0.93, green: 0.94, blue: 0.96)
    static let copper = Color(red: 0.78, green: 0.46, blue: 0.28)
    static let tide = Color(red: 0.22, green: 0.48, blue: 0.62)
}

struct AetherMark: View {
    var body: some View {
        ZStack {
            Circle()
                .stroke(AetherTheme.copper, lineWidth: 3)
            Capsule()
                .fill(AetherTheme.tide)
                .frame(width: 10, height: 28)
                .rotationEffect(.degrees(28))
        }
        .frame(width: 36, height: 36)
        .accessibilityHidden(true)
    }
}
